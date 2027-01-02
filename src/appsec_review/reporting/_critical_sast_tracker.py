"""Read-only collector and interactive HTML/JSON renderer for High/Critical SAST & Reachable SCA."""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Any

from appsec_review.review.claims import normalize_cwe
from appsec_review.review.issue_stream import lead_rows_file
from appsec_review.review.lead_families import BUILTIN_STYLISTIC_CLASSES
from appsec_review.review.risk_exceptions import keep_dependencies, keep_hits

from ._lead_decisions import HIGH_AND_ABOVE, LeadDecision, lead_decisions, most_open
from ._tracker_common import (
    SEVERITY_RANK,
    STATUS_LABELS,
    STATUS_NOT_AN_ISSUE,
    STATUS_ORDER,
    STATUS_REAL_ISSUE,
    STATUS_UNDETERMINED,
    AsvsCrosswalk,
    DownstreamDecisionSnapshot,
    RunMetadata,
    clean_tracker_str,
    cwe_numeric_key,
    esc,
    find_job_attempt,
    is_epoch_placeholder,
    load_rule_cwe_map,
    normalize_redacted_text,
    open_sqlite_readonly,
    parse_locator_path_line,
    render_asvs_select_options,
    render_bar_column,
    render_dossier_sources_html,
    render_poc_details_html,
    render_remediation_details_html,
    render_sev_pill,
    render_status_chips_html,
    render_status_pill,
    safe_read_json,
    sha256_file_safe,
    tracker_stylesheet,
)

CRITICAL_SAST_TRACKER_SCHEMA = "appsec-review/critical-sast-tracker/1"

_EXCLUDED_PATH_SEGMENTS: frozenset[str] = frozenset({
    "third_party",
    "third-party",
    "thirdparty",
    "vendor",
    "vendored",
    "extern",
    "external",
    "deps",
    "node_modules",
    "bower_components",
    "test",
    "tests",
    "testing",
    "__tests__",
    "mock",
    "mocks",
    "fixture",
    "fixtures",
    "testdata",
    "samples",
    "sample",
    "examples",
    "benchmarks",
})

_TEST_FILENAME_RE = re.compile(
    r"(?:^test_.*|.*_test\.[A-Za-z0-9_+]+$|.*_tests\.[A-Za-z0-9_+]+$|.*Test\.[A-Za-z0-9_+]+$|.*\.(?:test|spec)\.[A-Za-z0-9_+]+$)"
)

_EXCLUDED_SCANNERS: frozenset[str] = frozenset({
    "threat-model-stride",
    "owasp-workbench",
    "deterministic-build-security-rules",
})

_INFER_NOISE_RULES: frozenset[str] = frozenset({
    "PULSE_CONST_REFABLE",
    "PULSE_UNNECESSARY_COPY",
    "PULSE_UNNECESSARY_COPY_ASSIGNMENT",
    "PULSE_UNNECESSARY_COPY_INTERMEDIATE",
    "PULSE_UNNECESSARY_COPY_MOVABLE",
    "PULSE_UNNECESSARY_COPY_RETURN",
    "PULSE_READONLY_SHARED_PTR_PARAM",
    "DEAD_STORE",
    "INEFFICIENT_KEYSET_ITERATOR",
})

_CLANG_TIDY_NOISE_PREFIXES: tuple[str, ...] = (
    "readability-",
    "modernize-",
    "performance-",
    "llvm-",
    "llvmlibc-",
    "google-",
    "hicpp-",
    "zircon-",
    "abseil-",
    "fuchsia-",
    "altera-",
    "clang-diagnostic-",
    "misc-const-correctness",
    "misc-include-cleaner",
    "misc-unused-",
    "cppcoreguidelines-pro-type-",
    "cppcoreguidelines-avoid-",
    "cppcoreguidelines-special-member-functions",
)

_CODEQL_NOISE_RULES: frozenset[str] = frozenset({
    "cpp/cert/provide-a-valid-ordering-predicate",
    "cpp/cert/function-reuses-reserved-name",
    "cpp/cert/handle-all-exceptions",
    "cpp/cert/signal-handler-must-be-a-plain-old-function",
    "cpp/cert/range-check-string-element-access",
    "cpp/cert/range-check-vector-element-access",
    "cpp/cert/do-not-use-std-endl",
    "cpp/commented-out-code",
    "cpp/unused-local-variable",
    "cpp/unused-static-function",
})

_SHELLCHECK_NOISE_RULES: frozenset[str] = frozenset({
    "2148",
    "SC2148",
    "2086",
    "SC2086",
    "2034",
    "SC2034",
})

_CPPCHECK_NOISE_RULES: frozenset[str] = frozenset({
    "uninitMemberVar",
    "uninitMemberVarPrivate",
    "uninitMemberVarNoCtor",
    "noExplicitConstructor",
    "passedByValue",
    "useStlAlgorithm",
    "unreadVariable",
    "unusedFunction",
    "unusedStructMember",
    "variableScope",
    "constParameter",
    "constVariable",
    "cstyleCast",
    "missingIncludeSystem",
})

_FALLBACK_RULE_CWES: Mapping[str, str] = {
    "cpp/unbounded-write": "CWE-120",
    "cpp/overflowing-snprintf": "CWE-120",
    "cpp/command-line-injection": "CWE-78",
    "cpp/uncontrolled-process-operation": "CWE-78",
    "cpp/tainted-format-string": "CWE-134",
    "cpp/non-constant-format": "CWE-134",
    "cpp/use-after-free": "CWE-416",
    "cpp/cert/use-valid-references-for-elements-of-string": "CWE-416",
    "cpp/cert/uses-valid-container-element-access": "CWE-416",
    "cpp/path-injection": "CWE-22",
    "cpp/world-writable-file-creation": "CWE-732",
    "cpp/uncontrolled-allocation-size": "CWE-789",
    "py/sql-injection": "CWE-89",
    "py/command-line-injection": "CWE-78",
    "py/path-injection": "CWE-22",
    "py/url-redirection": "CWE-601",
    "py/ssrf": "CWE-918",
    "USE_AFTER_FREE": "CWE-416",
    "NULLPTR_DEREFERENCE": "CWE-476",
    "BUFFER_OVERRUN_L1": "CWE-787",
    "BUFFER_OVERRUN_L2": "CWE-787",
    "BUFFER_OVERRUN_L3": "CWE-787",
    "BUFFER_OVERRUN_U5": "CWE-787",
    "deallocuse": "CWE-416",
    "rules.appsec-review.review-signal.sink.cpp-copy-length-not-bounded": "CWE-120",
    "rules.appsec-review.review-signal.sink.cpp-banned-function-high": "CWE-120",
    "appsec-review.sei-cert.cpp.str51-cpp.string-from-null-pointer": "CWE-476",
    "DS-0002": "CWE-250",
    "CKV_K8S_16": "CWE-250",
    "CKV_K8S_17": "CWE-250",
    "CKV_K8S_19": "CWE-250",
    "CKV_K8S_20": "CWE-250",
    "CKV_K8S_27": "CWE-250",
    "CKV_K8S_37": "CWE-250",
    "CKV_K8S_40": "CWE-250",
    "CKV_AZURE_10": "CWE-284",
    "AZU-0047": "CWE-284",
    "AZU-0050": "CWE-284",
    "AZU-0012": "CWE-284",
    "AZU-0041": "CWE-284",
    "AZU-0043": "CWE-284",
    "CKV2_AZURE_33": "CWE-284",
    "CKV2_AZURE_47": "CWE-200",
    "CKV_AZURE_190": "CWE-200",
    "CKV_AZURE_59": "CWE-200",
    "CKV_AZURE_34": "CWE-200",
    "AZU-0007": "CWE-200",
    "AZU-0008": "CWE-319",
    "AZU-0011": "CWE-326",
    "AZU-0059": "CWE-319",
}

SCANNER_DISPLAY_NAMES: Mapping[str, str] = {
    "codeql": "CodeQL",
    "semgrep": "Semgrep",
    "tool-semgrep": "Semgrep",
    "opengrep": "OpenGrep",
    "tool-opengrep": "OpenGrep",
    "clang-static-analyzer": "ClangSA",
    "tool-clang-static-analysis": "ClangSA",
    "clang-static-analysis": "ClangSA",
    "cppcheck": "Cppcheck",
    "tool-cppcheck": "Cppcheck",
    "infer": "Infer",
    "trivy": "Trivy",
    "tool-trivy": "Trivy",
    "checkov": "Checkov",
    "tool-checkov": "Checkov",
    "gitleaks": "Gitleaks",
    "tool-gitleaks": "Gitleaks",
    "gosec": "Gosec",
    "tool-gosec": "Gosec",
    "spotbugs": "SpotBugs",
    "tool-spotbugs": "SpotBugs",
    "mobsfscan": "MobSFScan",
    "tool-mobsfscan": "MobSFScan",
    "zizmor": "Zizmor",
    "tool-zizmor": "Zizmor",
    "native-advisory-lookup": "DepIntel",
    "sca-reachability": "DepIntel",
    "library-reachability": "LibReach",
    "dependency-intelligence": "DepIntel",
    "tool-cve-bin-tool": "cve-bin-tool",
    "cve-bin-tool": "cve-bin-tool",
    "grype": "Grype",
    "tool-grype": "Grype",
    "osv-scanner": "OSV-Scanner",
    "tool-osv-scanner": "OSV-Scanner",
}

_TOOL_ORDER: Mapping[str, int] = {
    "CodeQL": 0,
    "ClangSA": 1,
    "Infer": 2,
    "Cppcheck": 3,
    "Semgrep": 4,
    "OpenGrep": 5,
    "Gitleaks": 6,
    "Trivy": 7,
    "Checkov": 8,
    "DepIntel": 9,
    "cve-bin-tool": 10,
}

_VULN_CLASS_BY_CWE: Mapping[str, str] = {
    "CWE-119": "Memory & Buffer Safety",
    "CWE-120": "Memory & Buffer Safety",
    "CWE-121": "Memory & Buffer Safety",
    "CWE-122": "Memory & Buffer Safety",
    "CWE-125": "Memory & Buffer Safety",
    "CWE-787": "Memory & Buffer Safety",
    "CWE-789": "Memory & Buffer Safety",
    "CWE-190": "Integer & Bounds Handling",
    "CWE-416": "Object Lifetime (Use-After-Free)",
    "CWE-415": "Object Lifetime (Double-Free)",
    "CWE-476": "Null Pointer Dereference",
    "CWE-78": "Command Injection",
    "CWE-89": "SQL Injection",
    "CWE-79": "Cross-Site Scripting (XSS)",
    "CWE-134": "Format String Vulnerability",
    "CWE-22": "Path Traversal & File Access",
    "CWE-732": "Insecure Permissions",
    "CWE-250": "Container & Runtime Privilege",
    "CWE-284": "Network & Cloud Access Control",
    "CWE-200": "Public Storage & Exposure",
    "CWE-319": "Cleartext / Weak Transport TLS",
    "CWE-326": "Cleartext / Weak Transport TLS",
    "CWE-798": "Hardcoded Secret / Credential",
    "CWE-601": "Open Redirect",
    "CWE-918": "Server-Side Request Forgery",
    "CWE-674": "Uncontrolled Recursion / DoS",
}


def canonical_tool_name(raw_scanner: str) -> str:
    key = str(raw_scanner or "").strip().lower()
    if key in SCANNER_DISPLAY_NAMES:
        return SCANNER_DISPLAY_NAMES[key]
    stripped = key.removeprefix("tool-")
    if stripped in SCANNER_DISPLAY_NAMES:
        return SCANNER_DISPLAY_NAMES[stripped]
    if stripped.startswith("codeql"):
        return "CodeQL"
    if "clang-static" in stripped:
        return "ClangSA"
    return stripped or "SAST"


def is_excluded_sast_path(path: str | None, catalog_dispositions: Mapping[str, str] | None = None) -> bool:
    if not path:
        return False
    norm = str(path).strip().replace("\\", "/").lstrip("./")
    if not norm:
        return False
    if catalog_dispositions:
        disp = str(catalog_dispositions.get(norm) or "").upper()
        if disp in {"VENDORED", "TEST", "GENERATED", "SDK"}:
            return True
    parts = [p for p in norm.split("/") if p]
    for seg in parts[:-1]:
        if seg.lower() in _EXCLUDED_PATH_SEGMENTS:
            return True
    basename = parts[-1]
    if basename.lower() in _EXCLUDED_PATH_SEGMENTS or _TEST_FILENAME_RE.match(basename):
        return True
    return False


def is_noise_scanner_rule(
    scanner: str,
    rule_id: str,
    *,
    category: str | None = None,
    message: str | None = None,
) -> bool:
    sc = str(scanner or "").strip().lower()
    sc_base = sc.removeprefix("tool-")
    rid = str(rule_id or "").strip()
    rid_low = rid.lower()
    cat_low = str(category or "").strip().lower()
    msg_low = str(message or "").strip().lower()

    if sc in _EXCLUDED_SCANNERS or sc_base in _EXCLUDED_SCANNERS:
        return True
    if rid.startswith(("TM.", "ASVS:")):
        return True
    # The review never takes these for leads, so nothing would ever decide them here.
    if any(item.matches(name, None, rid) for item in BUILTIN_STYLISTIC_CLASSES for name in {sc, f"tool-{sc_base}"}):
        return True
    if cat_low in {"shell_lint", "config_lint", "style", "maintainability"}:
        return True
    if sc_base == "infer":
        if rid in _INFER_NOISE_RULES or rid_low.startswith("pulse_const_refable") or "unnecessary_copy" in rid_low:
            return True
        if cat_low == "perf regression":
            return True
    if sc_base == "clang-tidy" or any(rid_low.startswith(pref) for pref in _CLANG_TIDY_NOISE_PREFIXES):
        return True
    if sc_base == "shellcheck" and rid in _SHELLCHECK_NOISE_RULES:
        return True
    if sc_base == "cppcheck" and rid in _CPPCHECK_NOISE_RULES:
        return True
    if sc_base.startswith("codeql") or rid_low.startswith("cpp/cert/"):
        if rid in _CODEQL_NOISE_RULES:
            return True
        if "operator[]" in msg_low and "range-check" in rid_low:
            return True
    return False


def _infer_cwe_from_cve_description(description: str) -> str | None:
    low = description.lower()
    if "use-after-free" in low or "use after free" in low:
        return "CWE-416"
    if (
        "heap-based buffer overflow" in low
        or "buffer overflow" in low
        or "out-of-bounds write" in low
        or "memory corruption" in low
    ):
        return "CWE-787"
    if "out-of-bounds read" in low or "out of bounds read" in low or "over-read" in low:
        return "CWE-125"
    if "out-of-bounds" in low or "out of bounds" in low:
        return "CWE-787"
    if "integer overflow" in low:
        return "CWE-190"
    if "uncontrolled recursion" in low or "stack exhaustion" in low or "stack consumption" in low:
        return "CWE-674"
    if (
        "null pointer dereference" in low
        or "segmentation violation" in low
        or "segmentation fault" in low
        or "sigsegv" in low
    ):
        return "CWE-476"
    m = re.search(r"\bCWE-(\d+)\b", description, re.IGNORECASE)
    if m:
        return f"CWE-{int(m.group(1))}"
    return None


def _dedupe_family_key(rule_id: str, cwe_id: str | None, category: str) -> str:
    if cwe_id in {"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-787"}:
        return "mem_bounds_write"
    if cwe_id == "CWE-416":
        return "use_after_free"
    if cwe_id == "CWE-476":
        return "null_deref"
    if cwe_id == "CWE-78":
        return "cmd_injection"
    if cwe_id == "CWE-134":
        return "format_string"
    if cwe_id == "CWE-22":
        return "path_traversal"
    if cwe_id == "CWE-200" and category == "iac":
        return "iac_public_storage"
    if cwe_id in {"CWE-319", "CWE-326"} and category == "iac":
        return "iac_tls_transport"
    if cwe_id:
        return cwe_id
    rid_low = rule_id.lower()
    if "copy-length" in rid_low or "banned-function" in rid_low or "strcpy" in rid_low or "memcpy" in rid_low:
        return "mem_bounds_write"
    return rid_low


def _component_label_for_path(path: str | None) -> str:
    if not path:
        return "dependencies"
    norm = path.replace("\\", "/").lstrip("./")
    parts = norm.split("/")
    if len(parts) == 1:
        return "root"
    if parts[0] in {"app", "gameserver", "storage", "deploy", "web", "src"}:
        return f"{parts[0]}/{parts[1]}" if len(parts) > 2 else parts[0]
    return parts[0]


@dataclass(slots=True)
class RawSignalHit:
    observation_id: str
    scanner: str
    tool_label: str
    rule_id: str
    category: str  # "sast" | "iac" | "sca"
    path: str | None
    start_line: int | None
    end_line: int | None
    symbol: str | None
    reported_severity: str
    assessed_severity: str | None
    effective_severity: str
    cwe_id: str | None
    message: str
    taint_summary: str | None = None
    advisory_id: str | None = None
    package_coord: str | None = None
    call_sites: list[str] = field(default_factory=list)
    is_primary_high_crit: bool = True


def _load_symbol_spans(run_root: Path, *, include_inflight: bool) -> dict[str, list[tuple[int, int, str]]]:
    spans_by_file: dict[str, list[tuple[int, int, str]]] = defaultdict(list)
    prio_att = find_job_attempt(run_root, "job_review_prioritization", include_inflight=include_inflight)
    if prio_att is not None:
        prio_doc = safe_read_json(prio_att.out_dir / "prioritization_documents" / "priority.json")
        if isinstance(prio_doc, Mapping) and isinstance(prio_doc.get("functions"), list):
            for fn in prio_doc["functions"]:
                if not isinstance(fn, Mapping) or fn.get("anonymous"):
                    continue
                fpath = fn.get("path")
                sline = fn.get("start_line")
                eline = fn.get("end_line") if fn.get("end_line") is not None else sline
                sym = str(fn.get("qualified_name") or fn.get("name") or "").strip()
                if isinstance(fpath, str) and isinstance(sline, int) and sline > 0 and sym and not sym.startswith("<anonymous"):
                    end_val = int(eline) if isinstance(eline, int) and eline >= sline else sline
                    spans_by_file[fpath].append((sline, end_val, sym))
    for job_id in ("job_code_graph_index", "job_target_catalog"):
        att = find_job_attempt(run_root, job_id, include_inflight=include_inflight)
        if att is None or not att.out_dir.is_dir():
            continue
        for sq in sorted(att.out_dir.rglob("*.sqlite")):
            if "alternate_cpg" not in sq.as_posix() and job_id != "job_target_catalog":
                continue
            try:
                conn = open_sqlite_readonly(sq)
                try:
                    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    if "entities" not in tables:
                        continue
                    for name, pjson in conn.execute(
                        "SELECT name, payload_json FROM entities WHERE kind='symbol' AND name IS NOT NULL"
                    ):
                        pay = json.loads(pjson) if isinstance(pjson, str) and pjson else {}
                        if not isinstance(pay, Mapping):
                            continue
                        loc = pay.get("location")
                        if not isinstance(loc, Mapping):
                            continue
                        fpath = loc.get("path")
                        sline = loc.get("start_line") if loc.get("start_line") is not None else loc.get("line")
                        eline = loc.get("end_line") if loc.get("end_line") is not None else sline
                        if isinstance(fpath, str) and isinstance(sline, int) and sline > 0:
                            end_val = int(eline) if isinstance(eline, int) and eline >= sline else sline
                            sym = str(pay.get("qualified_name") or name).strip()
                            if sym:
                                spans_by_file[fpath].append((sline, end_val, sym))
                finally:
                    conn.close()
            except Exception:
                continue
    for fpath in spans_by_file:
        spans_by_file[fpath].sort(key=lambda item: (item[1] - item[0], item[0]))
    return spans_by_file


def _lookup_enclosing_symbol(
    spans_by_file: Mapping[str, Sequence[tuple[int, int, str]]],
    path: str | None,
    line: int | None,
) -> str | None:
    if not path or not line:
        return None
    for sline, eline, sym in spans_by_file.get(path, ()):
        if sline <= line <= eline:
            return sym
    return None



POC_STATUS_RANK: Mapping[str, int] = {
    "compile_verified": 7,
    "artifact_generated": 6,
    "compile_failed": 5,
    "insufficient_evidence": 4,
    "policy_denied": 3,
    "unsafe_to_attempt": 2,
    "not_applicable": 1,
}

_POC_CWE_TO_FAMILIES: Mapping[str, frozenset[str]] = {
    "CWE-119": frozenset({"memory_bounds"}),
    "CWE-120": frozenset({"memory_bounds"}),
    "CWE-121": frozenset({"memory_bounds"}),
    "CWE-122": frozenset({"memory_bounds"}),
    "CWE-124": frozenset({"memory_bounds"}),
    "CWE-125": frozenset({"memory_bounds", "oob_read"}),
    "CWE-126": frozenset({"memory_bounds", "oob_read"}),
    "CWE-127": frozenset({"memory_bounds", "oob_read"}),
    "CWE-131": frozenset({"memory_bounds", "integer_alloc"}),
    "CWE-787": frozenset({"memory_bounds"}),
    "CWE-788": frozenset({"memory_bounds"}),
    "CWE-805": frozenset({"memory_bounds"}),
    "CWE-190": frozenset({"integer_alloc", "memory_bounds"}),
    "CWE-191": frozenset({"integer_alloc", "memory_bounds"}),
    "CWE-195": frozenset({"integer_alloc", "memory_bounds"}),
    "CWE-680": frozenset({"integer_alloc", "memory_bounds"}),
    "CWE-681": frozenset({"integer_alloc"}),
    "CWE-789": frozenset({"integer_alloc", "resource_exhaustion"}),
    "CWE-415": frozenset({"object_lifetime"}),
    "CWE-416": frozenset({"object_lifetime"}),
    "CWE-672": frozenset({"object_lifetime"}),
    "CWE-825": frozenset({"object_lifetime"}),
    "CWE-476": frozenset({"null_deref"}),
    "CWE-77": frozenset({"command_injection", "injection"}),
    "CWE-78": frozenset({"command_injection", "injection"}),
    "CWE-88": frozenset({"command_injection", "injection"}),
    "CWE-134": frozenset({"format_string"}),
    "CWE-74": frozenset({"injection"}),
    "CWE-79": frozenset({"injection", "xss"}),
    "CWE-89": frozenset({"injection", "sql_injection"}),
    "CWE-90": frozenset({"injection"}),
    "CWE-94": frozenset({"injection"}),
    "CWE-138": frozenset({"injection"}),
    "CWE-917": frozenset({"injection"}),
    "CWE-22": frozenset({"path_traversal"}),
    "CWE-23": frozenset({"path_traversal"}),
    "CWE-36": frozenset({"path_traversal"}),
    "CWE-59": frozenset({"path_traversal"}),
    "CWE-61": frozenset({"path_traversal"}),
    "CWE-73": frozenset({"path_traversal"}),
    "CWE-287": frozenset({"authn"}),
    "CWE-288": frozenset({"authn"}),
    "CWE-290": frozenset({"authn"}),
    "CWE-294": frozenset({"authn"}),
    "CWE-306": frozenset({"authn"}),
    "CWE-307": frozenset({"authn"}),
    "CWE-345": frozenset({"authn", "crypto_tls"}),
    "CWE-347": frozenset({"authn", "crypto_tls"}),
    "CWE-522": frozenset({"authn"}),
    "CWE-613": frozenset({"authn"}),
    "CWE-798": frozenset({"authn", "secrets"}),
    "CWE-250": frozenset({"authz_privilege", "config_hardening"}),
    "CWE-269": frozenset({"authz_privilege"}),
    "CWE-276": frozenset({"authz_privilege", "config_hardening"}),
    "CWE-284": frozenset({"authz_privilege", "config_hardening"}),
    "CWE-285": frozenset({"authz_privilege"}),
    "CWE-639": frozenset({"authz_privilege"}),
    "CWE-732": frozenset({"authz_privilege", "config_hardening"}),
    "CWE-862": frozenset({"authz_privilege"}),
    "CWE-863": frozenset({"authz_privilege"}),
    "CWE-915": frozenset({"authz_privilege", "injection"}),
    "CWE-1188": frozenset({"config_hardening", "authn"}),
    "CWE-1327": frozenset({"config_hardening"}),
    "CWE-295": frozenset({"crypto_tls"}),
    "CWE-311": frozenset({"crypto_tls", "config_hardening"}),
    "CWE-312": frozenset({"crypto_tls", "info_disclosure"}),
    "CWE-319": frozenset({"crypto_tls", "config_hardening"}),
    "CWE-321": frozenset({"crypto_tls", "secrets"}),
    "CWE-326": frozenset({"crypto_tls"}),
    "CWE-327": frozenset({"crypto_tls"}),
    "CWE-328": frozenset({"crypto_tls"}),
    "CWE-330": frozenset({"crypto_tls"}),
    "CWE-338": frozenset({"crypto_tls"}),
    "CWE-200": frozenset({"info_disclosure", "config_hardening"}),
    "CWE-203": frozenset({"info_disclosure", "authn"}),
    "CWE-209": frozenset({"info_disclosure"}),
    "CWE-532": frozenset({"info_disclosure"}),
    "CWE-362": frozenset({"race_condition"}),
    "CWE-367": frozenset({"race_condition", "path_traversal"}),
    "CWE-601": frozenset({"ssrf_redirect"}),
    "CWE-918": frozenset({"ssrf_redirect"}),
    "CWE-400": frozenset({"resource_exhaustion"}),
    "CWE-674": frozenset({"resource_exhaustion"}),
    "CWE-770": frozenset({"resource_exhaustion"}),
    "CWE-502": frozenset({"deserialization"}),
}

_POC_PRED_TO_FAMILIES: Mapping[str, frozenset[str]] = {
    "memory_bounds_violation": frozenset({"memory_bounds", "oob_read"}),
    "integer_overflow": frozenset({"integer_alloc", "memory_bounds"}),
    "numeric_truncation_or_wraparound": frozenset({"integer_alloc", "memory_bounds"}),
    "object_lifetime_violation": frozenset({"object_lifetime"}),
    "use_after_free": frozenset({"object_lifetime"}),
    "null_dereference": frozenset({"null_deref"}),
    "command_injection": frozenset({"command_injection", "injection"}),
    "format_string": frozenset({"format_string"}),
    "sql_injection": frozenset({"sql_injection", "injection"}),
    "xss": frozenset({"xss", "injection"}),
    "injection": frozenset({"injection", "xss", "sql_injection", "command_injection"}),
    "path_traversal": frozenset({"path_traversal"}),
    "authn_bypass": frozenset({"authn", "secrets"}),
    "hardcoded_secret": frozenset({"authn", "secrets"}),
    "authz_bypass": frozenset({"authz_privilege", "config_hardening"}),
    "privilege_escalation": frozenset({"authz_privilege", "config_hardening"}),
    "crypto_misuse": frozenset({"crypto_tls", "secrets"}),
    "tls_verification_bypass": frozenset({"crypto_tls"}),
    "cleartext_transmission": frozenset({"crypto_tls", "config_hardening"}),
    "information_disclosure": frozenset({"info_disclosure", "config_hardening"}),
    "race_condition": frozenset({"race_condition"}),
    "ssrf": frozenset({"ssrf_redirect"}),
    "open_redirect": frozenset({"ssrf_redirect"}),
    "resource_exhaustion": frozenset({"resource_exhaustion", "integer_alloc"}),
    "insecure_deserialization": frozenset({"deserialization"}),
    "unsafe_configuration": frozenset({"config_hardening", "authz_privilege"}),
}


def best_poc_status(statuses: Sequence[str | None]) -> str | None:
    best: str | None = None
    best_key = (-1, "")
    for raw in statuses:
        if not isinstance(raw, str):
            continue
        st = raw.strip()
        if not st:
            continue
        cand_key = (POC_STATUS_RANK.get(st, 0), st)
        if best is None or cand_key > best_key:
            best = st
            best_key = cand_key
    return best


def _norm_poc_path(path: str | None) -> str:
    if not isinstance(path, str):
        return ""
    clean = path.strip().replace("\\", "/")
    for pref in ("/target/source/", "target:"):
        if clean.startswith(pref):
            clean = clean[len(pref) :]
    return clean.lstrip("./").lstrip("/")


def _is_iac_or_config_poc_path(norm_path: str) -> bool:
    low = norm_path.lower()
    base = low.rsplit("/", 1)[-1]
    if base == "dockerfile" or base.startswith("dockerfile.") or "compose" in base:
        return True
    return low.endswith((".tf", ".tfvars", ".yaml", ".yml", ".toml", ".ini", ".conf"))


def _poc_weakness_families(cwe_id: str | None, security_predicate: str | None = None) -> frozenset[str]:
    out: set[str] = set()
    nc = normalize_cwe(cwe_id) if cwe_id else None
    if nc and nc in _POC_CWE_TO_FAMILIES:
        out.update(_POC_CWE_TO_FAMILIES[nc])
    if security_predicate:
        pred_key = str(security_predicate).strip().lower()
        if pred_key in _POC_PRED_TO_FAMILIES:
            out.update(_POC_PRED_TO_FAMILIES[pred_key])
    return frozenset(out)


def _poc_weakness_compatible(
    cwe_a: str | None,
    pred_a: str | None,
    cwe_b: str | None,
    pred_b: str | None,
) -> bool:
    nc_a = normalize_cwe(cwe_a) if cwe_a else None
    nc_b = normalize_cwe(cwe_b) if cwe_b else None
    if nc_a and nc_b and nc_a == nc_b:
        return True
    fams_a = _poc_weakness_families(nc_a, pred_a)
    fams_b = _poc_weakness_families(nc_b, pred_b)
    if fams_a and fams_b:
        return bool(fams_a & fams_b)
    return True


@dataclass(slots=True)
class _IndexedPocEntry:
    status: str
    claim_id: str | None = None
    finding_id: str | None = None
    cwe_id: str | None = None
    security_predicate: str | None = None
    anchors: dict[str, list[tuple[int | None, bool]]] = field(default_factory=dict)


class PocOutcomeJoiner:
    """Read-only index joining PoC outcomes strictly across claim_id, finding_package_id, and exact merged claim aliases."""

    def __init__(self) -> None:
        self.by_claim: dict[str, list[str]] = defaultdict(list)
        self.by_finding: dict[str, list[str]] = defaultdict(list)
        self.omitted_claims: set[str] = set()
        self.detail_by_claim: dict[str, dict[str, Any]] = {}
        self.detail_by_finding: dict[str, dict[str, Any]] = {}
        self.claim_aliases: dict[str, set[str]] = defaultdict(set)
        self.possible_dup_peers: dict[str, set[str]] = defaultdict(set)
        self.claim_to_findings: dict[str, set[str]] = defaultdict(set)
        self.finding_to_claim: dict[str, str] = {}
        self.pkg_to_claims: dict[str, set[str]] = defaultdict(set)
        self.claim_meta: dict[str, dict[str, Any]] = {}
        self.entries_by_path: dict[str, list[_IndexedPocEntry]] = defaultdict(list)

    def link_claims(self, cid_a: str | None, cid_b: str | None) -> None:
        if cid_a and cid_b and cid_a != cid_b:
            self.claim_aliases[cid_a].add(cid_b)
            self.claim_aliases[cid_b].add(cid_a)

    def link_claim_finding(self, cid: str | None, fid: str | None) -> None:
        if cid and fid:
            self.claim_to_findings[cid].add(fid)
            self.finding_to_claim.setdefault(fid, cid)

    def _expand_claims(self, seeds: Sequence[str]) -> set[str]:
        visited: set[str] = {s for s in seeds if s}
        queue = list(visited)
        while queue:
            cur = queue.pop()
            for nxt in self.claim_aliases.get(cur, ()):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        return visited

    def _expand_claims_and_findings(
        self,
        claim_ids: Sequence[str] = (),
        finding_ids: Sequence[str] = (),
    ) -> tuple[set[str], set[str]]:
        clean_cids = [str(c) for c in claim_ids if c]
        clean_fids = [str(f) for f in finding_ids if f]
        seed_cids = list(clean_cids)
        for f in clean_fids:
            fc = self.finding_to_claim.get(f)
            if fc and fc not in seed_cids:
                seed_cids.append(fc)
        expanded_cids = self._expand_claims(seed_cids)
        expanded_fids = set(clean_fids)
        for ec in expanded_cids:
            expanded_fids.update(self.claim_to_findings.get(ec, ()))
        return expanded_cids, expanded_fids

    def is_omitted(
        self,
        *,
        claim_ids: Sequence[str] = (),
        finding_ids: Sequence[str] = (),
    ) -> bool:
        expanded_cids, expanded_fids = self._expand_claims_and_findings(claim_ids, finding_ids)
        if any(self.by_claim.get(c) for c in expanded_cids) or any(self.by_finding.get(f) for f in expanded_fids):
            return False
        return bool(expanded_cids & self.omitted_claims)

    def resolve(
        self,
        *,
        claim_ids: Sequence[str] = (),
        finding_ids: Sequence[str] = (),
        package_ids: Sequence[str] = (),
        locations: Sequence[str | tuple[str | None, int | None]] = (),
        cwe_id: str | None = None,
        security_predicate: str | None = None,
        allow_location_fallback: bool = True,
    ) -> str | None:
        del package_ids, locations, cwe_id, security_predicate, allow_location_fallback
        clean_cids = [str(c) for c in claim_ids if c]
        clean_fids = [str(f) for f in finding_ids if f]

        direct_c = best_poc_status([st for c in clean_cids for st in self.by_claim.get(c, ())])
        if direct_c is not None:
            return direct_c

        direct_f = best_poc_status([st for f in clean_fids for st in self.by_finding.get(f, ())])
        if direct_f is not None:
            return direct_f

        expanded_cids, expanded_fids = self._expand_claims_and_findings(clean_cids, clean_fids)
        alias_hit = best_poc_status(
            [st for c in sorted(expanded_cids) for st in self.by_claim.get(c, ())]
            + [st for f in sorted(expanded_fids) for st in self.by_finding.get(f, ())]
        )
        if alias_hit is not None:
            return alias_hit

        if expanded_cids & self.omitted_claims:
            return None

        return None

    def resolve_detail(
        self,
        *,
        claim_ids: Sequence[str] = (),
        finding_ids: Sequence[str] = (),
        fallback_status: str | None = None,
        downstream: DownstreamDecisionSnapshot | None = None,
    ) -> dict[str, Any] | None:
        clean_cids = [str(c) for c in claim_ids if c]
        clean_fids = [str(f) for f in finding_ids if f]

        def _pick(cands: Sequence[dict[str, Any]]) -> dict[str, Any]:
            return max(
                cands,
                key=lambda d: (POC_STATUS_RANK.get(str(d.get("status") or ""), 0), str(d.get("status") or "")),
            )

        direct_c = [self.detail_by_claim[c] for c in clean_cids if c in self.detail_by_claim]
        if direct_c:
            return dict(_pick(direct_c))
        direct_f = [self.detail_by_finding[f] for f in clean_fids if f in self.detail_by_finding]
        if direct_f:
            return dict(_pick(direct_f))

        expanded_cids, expanded_fids = self._expand_claims_and_findings(clean_cids, clean_fids)
        alias_hits = [self.detail_by_claim[c] for c in sorted(expanded_cids) if c in self.detail_by_claim] + [
            self.detail_by_finding[f] for f in sorted(expanded_fids) if f in self.detail_by_finding
        ]
        if alias_hits:
            return dict(_pick(alias_hits))

        if expanded_cids & self.omitted_claims:
            if downstream is not None:
                return downstream.make_omitted_poc_detail()
            return {
                "status": None,
                "omitted_by_budget": True,
                "execution": "not_performed_by_policy",
                "execution_policy": None,
                "runtime_verified": False,
                "reason": "PoC generation omitted by budget cap",
                "one_line_command": None,
                "entrypoint": None,
                "control_entrypoint": None,
                "source_file": None,
                "source_code": None,
                "standalone_file": None,
                "standalone_code": None,
            }

        if fallback_status:
            if downstream is not None:
                return downstream.resolve_poc_detail(fallback_status=fallback_status)
            return {
                "status": fallback_status,
                "omitted_by_budget": False,
                "execution": "not_performed_by_policy",
                "execution_policy": None,
                "runtime_verified": False,
                "reason": None,
                "one_line_command": None,
                "entrypoint": None,
                "control_entrypoint": None,
                "source_file": None,
                "source_code": None,
                "standalone_file": None,
                "standalone_code": None,
            }
        return None


def _extract_anchor_pairs(value: Any) -> list[tuple[str, int | None]]:
    pairs: list[tuple[str, int | None]] = []
    if isinstance(value, str) and value.strip():
        raw = value.strip()
        if "@" in raw and "/" in raw.split("@", 1)[1]:
            raw = raw.split("@", 1)[1]
        raw = raw.split(" ", 1)[0]
        p, ln = parse_locator_path_line(raw)
        np = _norm_poc_path(p)
        if np:
            pairs.append((np, ln if isinstance(ln, int) and ln > 0 else None))
    elif isinstance(value, Mapping):
        raw_p = value.get("path") or value.get("file") or value.get("target_path")
        raw_ln = value.get("line") if isinstance(value.get("line"), int) else value.get("start_line")
        if isinstance(raw_p, str):
            np = _norm_poc_path(raw_p)
            ln = int(raw_ln) if isinstance(raw_ln, int) and raw_ln > 0 else None
            if np:
                pairs.append((np, ln))
        elif isinstance(value.get("locator"), str):
            pairs.extend(_extract_anchor_pairs(value["locator"]))
    return pairs


def build_poc_outcome_joiner(
    run_root: Path,
    downstream: DownstreamDecisionSnapshot,
    *,
    include_inflight: bool = True,
    source_digests: dict[str, str] | None = None,
) -> PocOutcomeJoiner:
    joiner = PocOutcomeJoiner()
    joiner.omitted_claims.update(downstream.poc_omitted_claims)
    joiner.detail_by_claim.update(downstream.poc_by_claim)
    joiner.detail_by_finding.update(downstream.poc_by_finding)

    def _rec_digest(path: Path | None) -> None:
        if source_digests is None or path is None or not path.is_file():
            return
        try:
            rel = path.resolve().relative_to(run_root.resolve()).as_posix()
        except ValueError:
            rel = path.name
        d = sha256_file_safe(path)
        if d:
            source_digests.setdefault(rel, d)

    def _ensure_meta(cid: str) -> dict[str, Any]:
        return joiner.claim_meta.setdefault(
            cid, {"cwe_id": None, "security_predicate": None, "anchors": []}
        )

    def _add_meta_anchor(cid: str, norm_path: str, line: int | None, *, is_primary: bool) -> None:
        if not cid or not norm_path:
            return
        anchors: list[tuple[str, int | None, bool]] = _ensure_meta(cid)["anchors"]
        for idx, (ep, eln, eprim) in enumerate(anchors):
            if ep == norm_path and eln == line:
                if is_primary and not eprim:
                    anchors[idx] = (ep, eln, True)
                return
        anchors.append((norm_path, line, is_primary))

    def _ingest_finding_doc(fdoc: Mapping[str, Any]) -> None:
        fid = str(fdoc.get("finding_package_id") or fdoc.get("finding_id") or "").strip()
        cid = str(fdoc.get("claim_id") or "").strip()
        if cid and fid:
            joiner.link_claim_finding(cid, fid)
        for list_key in ("source_claim_ids", "merged_claim_ids", "raw_claim_ids"):
            for scid in fdoc.get(list_key) or ():
                scid_s = str(scid).strip()
                if scid_s:
                    joiner.link_claims(cid, scid_s)
                    joiner.link_claim_finding(scid_s, fid)
        if isinstance(fdoc.get("duplicate_of"), str) and fdoc["duplicate_of"]:
            joiner.link_claims(cid, str(fdoc["duplicate_of"]).strip())
        for pkg in fdoc.get("proposal_packages") or ():
            if pkg and cid:
                joiner.pkg_to_claims[str(pkg)].add(cid)
        if isinstance(fdoc.get("package_id"), str) and fdoc["package_id"] and cid:
            joiner.pkg_to_claims[fdoc["package_id"]].add(cid)

        if cid:
            m = _ensure_meta(cid)
            raw_cwe = fdoc.get("weakness_cwe") or fdoc.get("cwe_id") or fdoc.get("cwe")
            if not raw_cwe and isinstance(fdoc.get("title"), str):
                mc = re.search(r"\b(CWE-\d+)\b", fdoc["title"], re.IGNORECASE)
                if mc:
                    raw_cwe = mc.group(1)
            if raw_cwe and not m["cwe_id"]:
                m["cwe_id"] = normalize_cwe(str(raw_cwe))
            if fdoc.get("security_predicate") and not m["security_predicate"]:
                m["security_predicate"] = str(fdoc["security_predicate"])
            for anch_key in ("anchor", "primary_location", "location"):
                for np, ln in _extract_anchor_pairs(fdoc.get(anch_key)):
                    _add_meta_anchor(cid, np, ln, is_primary=True)

        inline_poc = fdoc.get("poc")
        inline_st = (
            str(inline_poc.get("status") or "").strip()
            if isinstance(inline_poc, Mapping)
            else (str(fdoc.get("poc_status") or "").strip() if isinstance(fdoc.get("poc_status"), str) else "")
        )
        if inline_st:
            if cid:
                joiner.by_claim[cid].append(inline_st)
            if fid:
                joiner.by_finding[fid].append(inline_st)

    isr_att = downstream.isr_attempt or find_job_attempt(
        run_root, "job_inference_security_review", include_inflight=include_inflight
    )
    if isr_att is not None:
        proj_path = isr_att.out_dir / "claim_ledger" / "projection.json"
        proj_doc = safe_read_json(proj_path)
        if isinstance(proj_doc, Mapping):
            _rec_digest(proj_path)
            for crow in proj_doc.get("claims") or ():
                if not isinstance(crow, Mapping) or not crow.get("claim_id"):
                    continue
                cid = str(crow["claim_id"])
                m = _ensure_meta(cid)
                if crow.get("weakness_cwe"):
                    m["cwe_id"] = normalize_cwe(str(crow["weakness_cwe"]))
                if crow.get("security_predicate"):
                    m["security_predicate"] = str(crow["security_predicate"])
                for dup_k in ("duplicate_of", "canonical_claim_id"):
                    if isinstance(crow.get(dup_k), str) and crow[dup_k]:
                        joiner.link_claims(cid, str(crow[dup_k]))
                for list_k in ("source_claim_ids", "merged_claim_ids"):
                    for sc in crow.get(list_k) or ():
                        if sc:
                            joiner.link_claims(cid, str(sc))
                if isinstance(crow.get("package_id"), str) and crow["package_id"]:
                    joiner.pkg_to_claims[crow["package_id"]].add(cid)
                for pp in crow.get("proposal_packages") or ():
                    if pp:
                        joiner.pkg_to_claims[str(pp)].add(cid)

            rels_map = proj_doc.get("relations")
            if isinstance(rels_map, Mapping):
                for cid_k, rlist in rels_map.items():
                    if not isinstance(rlist, list):
                        continue
                    cid_s = str(cid_k)
                    for r in rlist:
                        if not isinstance(r, Mapping) or r.get("kind") != "supports":
                            continue
                        is_prim = (
                            r.get("predicate") in {
                                "affected_construct", "source_to_sink_reachability",
                                "security_impact", "missing_or_ineffective_guard",
                            }
                            or r.get("entity_kind") in {"sink_site", "call_site", "ast_node", "source_span"}
                        )
                        for np, ln in _extract_anchor_pairs(r.get("locator")):
                            _add_meta_anchor(cid_s, np, ln, is_primary=is_prim)

        for m_rel in ("claim_ledger/merge.json", "claim_ledger/merged_claims.json"):
            m_path = isr_att.out_dir / m_rel
            m_doc = safe_read_json(m_path)
            if not isinstance(m_doc, Mapping):
                continue
            _rec_digest(m_path)
            for list_key in ("claims", "merged_claims", "items"):
                raw_claims = m_doc.get(list_key)
                if isinstance(raw_claims, list):
                    for mc in raw_claims:
                        if not isinstance(mc, Mapping) or not mc.get("claim_id"):
                            continue
                        mc_cid = str(mc["claim_id"])
                        for lk in ("source_claim_ids", "merged_claim_ids", "raw_claim_ids"):
                            for sc in mc.get(lk) or ():
                                if sc:
                                    joiner.link_claims(mc_cid, str(sc))
                        if isinstance(mc.get("duplicate_of"), str) and mc["duplicate_of"]:
                            joiner.link_claims(mc_cid, str(mc["duplicate_of"]))
                        for anch_k in ("anchor", "primary_location", "location"):
                            for np, ln in _extract_anchor_pairs(mc.get(anch_k)):
                                _add_meta_anchor(mc_cid, np, ln, is_primary=True)
                elif isinstance(raw_claims, Mapping):
                    for mc_cid, mc_val in raw_claims.items():
                        if isinstance(mc_val, Mapping):
                            for lk in ("source_claim_ids", "merged_claim_ids", "raw_claim_ids"):
                                for sc in mc_val.get(lk) or ():
                                    if sc:
                                        joiner.link_claims(str(mc_cid), str(sc))
                        elif isinstance(mc_val, list):
                            for sc in mc_val:
                                if isinstance(sc, str) and sc:
                                    joiner.link_claims(str(mc_cid), sc)

            prop_pkgs = m_doc.get("proposal_packages")
            if isinstance(prop_pkgs, Mapping):
                for cid_k, pkgs in prop_pkgs.items():
                    if isinstance(pkgs, list):
                        for p in pkgs:
                            if p:
                                joiner.pkg_to_claims[str(p)].add(str(cid_k))
            for pair in m_doc.get("possible_duplicates") or ():
                if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[0] and pair[1]:
                    a_s, b_s = str(pair[0]), str(pair[1])
                    joiner.possible_dup_peers[a_s].add(b_s)
                    joiner.possible_dup_peers[b_s].add(a_s)

        club_rep_path = isr_att.out_dir / "independent_club_verification" / "report.json"
        club_rep = safe_read_json(club_rep_path)
        if isinstance(club_rep, Mapping) and isinstance(club_rep.get("propositions"), list):
            _rec_digest(club_rep_path)
            for prow in club_rep["propositions"]:
                if not isinstance(prow, Mapping) or not prow.get("claim_id"):
                    continue
                cid = str(prow["claim_id"])
                fid = str(prow.get("promoted_finding_package_id") or "").strip()
                if fid:
                    joiner.link_claim_finding(cid, fid)
                if prow.get("promoted_package_id"):
                    joiner.pkg_to_claims[str(prow["promoted_package_id"])].add(cid)
                m = _ensure_meta(cid)
                if prow.get("cwe_id") and not m["cwe_id"]:
                    m["cwe_id"] = normalize_cwe(str(prow["cwe_id"]))
                if prow.get("security_predicate") and not m["security_predicate"]:
                    m["security_predicate"] = str(prow["security_predicate"])
                for r in prow.get("resolved_relations") or ():
                    if not isinstance(r, Mapping) or r.get("kind") != "supports":
                        continue
                    is_prim = (
                        r.get("predicate") in {
                            "affected_construct", "source_to_sink_reachability",
                            "security_impact", "missing_or_ineffective_guard",
                        }
                        or r.get("entity_kind") in {"sink_site", "call_site", "ast_node", "source_span"}
                    )
                    for np, ln in _extract_anchor_pairs(r.get("locator")):
                        _add_meta_anchor(cid, np, ln, is_primary=is_prim)

        for f_dir in (
            isr_att.out_dir / "scores_and_findings" / "findings",
            isr_att.out_dir / "independent_club_verification" / "promoted" / "findings",
        ):
            if f_dir.is_dir():
                for ff in sorted(f_dir.glob("*.json")):
                    fdoc = safe_read_json(ff)
                    if isinstance(fdoc, Mapping):
                        _ingest_finding_doc(fdoc)
        for fp_rel in ("scores_and_findings/finding_packages.json", "scores_and_findings/finding-packages.json"):
            fp_doc = safe_read_json(isr_att.out_dir / fp_rel)
            if isinstance(fp_doc, Mapping):
                for k_list in ("packages", "findings", "items"):
                    if isinstance(fp_doc.get(k_list), list):
                        for item in fp_doc[k_list]:
                            if isinstance(item, Mapping):
                                _ingest_finding_doc(item)
            elif isinstance(fp_doc, list):
                for item in fp_doc:
                    if isinstance(item, Mapping):
                        _ingest_finding_doc(item)

    raw_poc_candidates: list[Mapping[str, Any]] = []
    poc_att = downstream.poc_attempt or find_job_attempt(
        run_root, "job_poc_generation", include_inflight=include_inflight
    )
    if poc_att is not None:
        for rel_cand in (
            "poc_generation_summary/poc-generation.json",
            "poc_generation_summary/poc_outcomes.json",
            "poc_generation_summary/poc.json",
            "poc_outcomes/poc_outcomes.json",
        ):
            p_path = poc_att.out_dir / rel_cand
            p_doc = safe_read_json(p_path)
            if isinstance(p_doc, Mapping):
                for oc in p_doc.get("omitted_claims") or ():
                    if oc:
                        joiner.omitted_claims.add(str(oc).strip())
                rows = p_doc.get("candidates") or p_doc.get("items") or p_doc.get("poc_outcomes")
                if isinstance(rows, list):
                    _rec_digest(p_path)
                    raw_poc_candidates.extend(r for r in rows if isinstance(r, Mapping))
                    break

    fin_att = downstream.final_attempt
    if fin_att is not None:
        fr_path = fin_att.out_dir / "final_report_publications" / "final-report.json"
        fr_doc = safe_read_json(fr_path)
        if isinstance(fr_doc, Mapping):
            poc_sec = fr_doc.get("poc_outcomes") or fr_doc.get("poc")
            if isinstance(poc_sec, Mapping) and isinstance(poc_sec.get("items"), list):
                _rec_digest(fr_path)
                raw_poc_candidates.extend(r for r in poc_sec["items"] if isinstance(r, Mapping))

    seen_claims_with_cand: set[str] = set()
    for cand in raw_poc_candidates:
        status = str(cand.get("status") or cand.get("poc_status") or "").strip()
        if not status:
            continue
        cid = str(cand.get("claim_id") or "").strip() or None
        fp_block = cand.get("finding_package") if isinstance(cand.get("finding_package"), Mapping) else (
            cand.get("finding") if isinstance(cand.get("finding"), Mapping) else {}
        )
        fid = str(
            fp_block.get("finding_package_id")
            or fp_block.get("finding_id")
            or cand.get("finding_package_id")
            or cand.get("finding_id")
            or ""
        ).strip() or None
        if cid is None and fid is not None:
            cid = joiner.finding_to_claim.get(fid)
        if cid and fid:
            joiner.link_claim_finding(cid, fid)
        for lk in ("source_claim_ids", "merged_claim_ids", "raw_claim_ids"):
            for sc in cand.get(lk) or ():
                if sc and cid:
                    joiner.link_claims(cid, str(sc))
                elif sc and fid:
                    joiner.link_claim_finding(str(sc), fid)
        if isinstance(cand.get("package_id"), str) and cand["package_id"] and cid:
            joiner.pkg_to_claims[cand["package_id"]].add(cid)

        if cid:
            joiner.by_claim[cid].append(status)
            seen_claims_with_cand.add(cid)
        if fid:
            joiner.by_finding[fid].append(status)

        meta = joiner.claim_meta.get(cid or "", {})
        ent_cwe = (
            normalize_cwe(str(cand["cwe_id"]))
            if cand.get("cwe_id")
            else (normalize_cwe(str(cand["weakness_cwe"])) if cand.get("weakness_cwe") else meta.get("cwe_id"))
        )
        ent_pred = str(cand.get("security_predicate") or meta.get("security_predicate") or "") or None
        raw_anchors: list[tuple[str, int | None, bool]] = list(meta.get("anchors") or ())

        for anch_k in ("anchor", "location", "primary_location"):
            for np, ln in _extract_anchor_pairs(cand.get(anch_k)):
                raw_anchors.append((np, ln, True))
        if isinstance(cand.get("path"), str):
            for np, ln in _extract_anchor_pairs(
                {"path": cand["path"], "line": cand.get("line") or cand.get("start_line")}
            ):
                raw_anchors.append((np, ln, True))

        brief_raw = cand.get("brief")
        brief_doc: Mapping[str, Any] | None = None
        if isinstance(brief_raw, Mapping):
            if isinstance(brief_raw.get("path"), str) and ("sink" not in brief_raw and "trigger" not in brief_raw):
                loaded_b = safe_read_json(run_root / str(brief_raw["path"]))
                if isinstance(loaded_b, Mapping):
                    brief_doc = loaded_b
            else:
                brief_doc = brief_raw
        if isinstance(brief_doc, Mapping):
            for np, ln in _extract_anchor_pairs(brief_doc.get("sink")):
                raw_anchors.append((np, ln, True))
            pb = brief_doc.get("poc_basis") if isinstance(brief_doc.get("poc_basis"), Mapping) else brief_doc
            for trig in (pb.get("trigger") or ()) if isinstance(pb, Mapping) else ():
                if isinstance(trig, Mapping):
                    for np, ln in _extract_anchor_pairs(trig.get("where")):
                        raw_anchors.append((np, ln, True))
                    for np, ln in _extract_anchor_pairs(trig.get("field")):
                        raw_anchors.append((np, ln, False))
            pview = brief_doc.get("package_view")
            if isinstance(pview, Mapping) and isinstance(pview.get("neighborhood"), Mapping):
                for np, ln in _extract_anchor_pairs(pview["neighborhood"].get("function")):
                    raw_anchors.append((np, ln, True))
            bclaim = brief_doc.get("claim")
            if ent_cwe is None and isinstance(bclaim, Mapping) and isinstance(bclaim.get("title"), str):
                mc = re.search(r"\b(CWE-\d+)\b", bclaim["title"], re.IGNORECASE)
                if mc:
                    ent_cwe = normalize_cwe(mc.group(1))

        if isinstance(cand.get("poc_basis"), Mapping):
            inner_b = cand["poc_basis"].get("brief") if isinstance(cand["poc_basis"].get("brief"), Mapping) else cand["poc_basis"]
            if isinstance(inner_b, Mapping):
                for trig in inner_b.get("trigger") or ():
                    if isinstance(trig, Mapping):
                        for np, ln in _extract_anchor_pairs(trig.get("where")):
                            raw_anchors.append((np, ln, True))

        has_specific_code_anchor = any(
            ln is not None and ln > 1 and not _is_iac_or_config_poc_path(np)
            for np, ln, _prim in raw_anchors
        )
        anch_by_path: dict[str, list[tuple[int | None, bool]]] = defaultdict(list)
        for np, ln, is_prim in raw_anchors:
            if has_specific_code_anchor and (ln in (None, 1)):
                continue
            cur_list = anch_by_path[np]
            existing_idx = next((i for i, (eln, _) in enumerate(cur_list) if eln == ln), None)
            if existing_idx is None:
                cur_list.append((ln, is_prim))
            elif is_prim and not cur_list[existing_idx][1]:
                cur_list[existing_idx] = (ln, True)

        if anch_by_path:
            entry = _IndexedPocEntry(
                status=status,
                claim_id=cid,
                finding_id=fid,
                cwe_id=ent_cwe,
                security_predicate=ent_pred,
                anchors=dict(anch_by_path),
            )
            for np in anch_by_path:
                joiner.entries_by_path[np].append(entry)

    for cid, crec in downstream.claims.items():
        if not crec.poc_status or cid in seen_claims_with_cand:
            continue
        joiner.by_claim[cid].append(crec.poc_status)
        if crec.finding_package_id:
            joiner.link_claim_finding(cid, crec.finding_package_id)
            joiner.by_finding[crec.finding_package_id].append(crec.poc_status)
        meta = joiner.claim_meta.get(cid, {})
        anch_map: dict[str, list[tuple[int | None, bool]]] = defaultdict(list)
        for np, ln, is_prim in meta.get("anchors") or ():
            anch_map[np].append((ln, is_prim))
        if crec.primary_locator:
            for np, ln in _extract_anchor_pairs(crec.primary_locator):
                if (ln, True) not in anch_map[np]:
                    anch_map[np].append((ln, True))
        if anch_map:
            entry = _IndexedPocEntry(
                status=crec.poc_status,
                claim_id=cid,
                finding_id=crec.finding_package_id,
                cwe_id=meta.get("cwe_id"),
                security_predicate=meta.get("security_predicate"),
                anchors=dict(anch_map),
            )
            for np in anch_map:
                joiner.entries_by_path[np].append(entry)

    return joiner


def _load_catalog_dispositions(run_root: Path, *, include_inflight: bool) -> dict[str, str]:
    dispositions: dict[str, str] = {}
    prio_att = find_job_attempt(run_root, "job_review_prioritization", include_inflight=include_inflight)
    if prio_att is not None:
        cf_doc = safe_read_json(prio_att.out_dir / "prioritization_documents" / "catalog-files.json")
        if isinstance(cf_doc, Mapping):
            for fpath, meta in cf_doc.items():
                if isinstance(meta, Mapping) and meta.get("disposition"):
                    dispositions[str(fpath)] = str(meta["disposition"])
    return dispositions


def build_critical_sast_tracker(
    run_root: Path,
    *,
    downstream: DownstreamDecisionSnapshot,
    crosswalk: AsvsCrosswalk,
    run_meta: RunMetadata,
    observed_at: str,
    repository_root: Path | None = None,
    include_inflight: bool = True,
) -> tuple[dict[str, Any], str] | None:
    rule_cwe_map = load_rule_cwe_map(repository_root)
    catalog_dispositions = _load_catalog_dispositions(run_root, include_inflight=include_inflight)
    symbol_spans = _load_symbol_spans(run_root, include_inflight=include_inflight)

    source_digests: dict[str, str] = {}

    def _record_digest(path: Path | None) -> None:
        if path is not None and path.is_file():
            try:
                rel = path.resolve().relative_to(run_root.resolve()).as_posix()
            except ValueError:
                rel = path.name
            d = sha256_file_safe(path)
            if d:
                source_digests[rel] = d

    # 1. Load raw tool_observation rows from all SAST / IaC / Infer / CodeQL / DepIntel SQLite shards
    obs_rows: dict[str, dict[str, Any]] = {}
    any_producer_present = False
    for job_id in (
        "job_evidence_collection",
        "job_codeql_analysis",
        "job_clang_static_analysis",
        "job_cpp_compiled_analysis",
        "job_dependency_intelligence",
        "job_artifact_security_analysis",
    ):
        att = find_job_attempt(run_root, job_id, include_inflight=include_inflight)
        if att is None or not att.out_dir.is_dir():
            continue
        any_producer_present = True
        for sq in sorted(att.out_dir.rglob("*.sqlite")):
            try:
                conn = open_sqlite_readonly(sq)
                try:
                    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    if "entities" not in tables:
                        continue
                    cols = {r[1] for r in conn.execute("PRAGMA table_info(entities)").fetchall()}
                    name_col = "name" if "name" in cols else "NULL"
                    text_col = "text" if "text" in cols else "NULL"
                    pay_col = "payload_json" if "payload_json" in cols else "NULL"
                    for eid, name, text, pjson in conn.execute(
                        f"SELECT identity, {name_col}, {text_col}, {pay_col} FROM entities WHERE kind='tool_observation'"
                    ):
                        pay = json.loads(pjson) if isinstance(pjson, str) and pjson else {}
                        if not isinstance(pay, Mapping):
                            pay = {}
                        obs_rows[str(eid)] = {
                            "identity": str(eid),
                            "name": str(name or ""),
                            "text": str(text or ""),
                            "payload": pay,
                            "job_id": job_id,
                        }
                finally:
                    conn.close()
            except Exception:
                continue

    # Corroborated SAST clusters (for CWE family enrichment)
    ec_att = find_job_attempt(run_root, "job_evidence_collection", include_inflight=include_inflight)
    corroborated_cwe_by_loc: dict[tuple[str, int], str] = {}
    if ec_att is not None:
        corr_path = ec_att.out_dir / "corroborated_sast_evidence" / "corroborated-sast-evidence.json"
        corr_doc = safe_read_json(corr_path)
        if isinstance(corr_doc, Mapping) and isinstance(corr_doc.get("clusters"), list):
            _record_digest(corr_path)
            any_producer_present = True
            for cl in corr_doc["clusters"]:
                if not isinstance(cl, Mapping):
                    continue
                cwe_fam = normalize_cwe(str(cl.get("cwe_family") or "")) if cl.get("cwe_family") else None
                loc = cl.get("primary_location") if isinstance(cl.get("primary_location"), Mapping) else {}
                p = loc.get("path")
                ln = loc.get("start_line")
                if cwe_fam and isinstance(p, str) and isinstance(ln, int):
                    corroborated_cwe_by_loc[(p, ln)] = cwe_fam

    # DepIntel SCA reachability
    di_att = find_job_attempt(run_root, "job_dependency_intelligence", include_inflight=include_inflight)
    sca_advisories: dict[str, Mapping[str, Any]] = {}
    if di_att is not None:
        sca_path = di_att.out_dir / "sca_reachability" / "sca-reachability.json"
        sca_doc = safe_read_json(sca_path)
        if isinstance(sca_doc, Mapping) and isinstance(sca_doc.get("advisories"), list):
            _record_digest(sca_path)
            any_producer_present = True
            for adv in sca_doc["advisories"]:
                if isinstance(adv, Mapping) and adv.get("advisory_id"):
                    sca_advisories[str(adv["advisory_id"])] = adv

    # ISR lead triage, SAST alert accounting, and finding_lead menus
    saa_by_obs: dict[str, Mapping[str, Any]] = {}
    lead_menu_by_obs: dict[str, Mapping[str, Any]] = {}
    triage_by_obs: dict[str, tuple[str | None, str | None]] = {}
    decision_by_obs: dict[str, LeadDecision] = {}
    excluded_obs_ids: set[str] = set()

    isr_att = downstream.isr_attempt
    if isr_att is not None:
        lt_path = isr_att.out_dir / "lead_triage" / "lead-triage.json"
        lt_doc = safe_read_json(lt_path)
        if isinstance(lt_doc, Mapping):
            _record_digest(lt_path)
            any_producer_present = True
            for d_entry in lt_doc.get("deterministic") or ():
                if isinstance(d_entry, Mapping) and d_entry.get("lead_id"):
                    triage_by_obs[str(d_entry["lead_id"])] = (
                        str(d_entry["value"]) if d_entry.get("value") else None,
                        str(d_entry.get("reason") or "") or None,
                    )
            for l_entry in lt_doc.get("leads") or ():
                if isinstance(l_entry, Mapping) and l_entry.get("lead_id"):
                    ass = l_entry.get("assessed")
                    val = ass.get("value") if isinstance(ass, Mapping) else ass
                    rsn = ass.get("reason") if isinstance(ass, Mapping) else None
                    if isinstance(val, str):
                        triage_by_obs[str(l_entry["lead_id"])] = (val, str(rsn or "") or None)

        # The gate writes its rows before lead-triage.json, so they are read without it too.
        decision_by_obs = lead_decisions(
            isr_att.attempt_dir, lt_doc.get("first_check") if isinstance(lt_doc, Mapping) else None
        )
        if decision_by_obs:
            _record_digest(lead_rows_file(isr_att.attempt_dir))
            any_producer_present = True

        for saa_rel in (
            "scores_and_findings/sast-alert-accounting.json",
            "review_packages/sast-alert-accounting.json",
            "review_packages/sast-alert-accounting-initial.json",
        ):
            saa_p = isr_att.out_dir / saa_rel
            saa_doc = safe_read_json(saa_p)
            if isinstance(saa_doc, Mapping) and isinstance(saa_doc.get("alerts"), list):
                _record_digest(saa_p)
                any_producer_present = True
                for a in saa_doc["alerts"]:
                    if isinstance(a, Mapping) and a.get("observation_id"):
                        saa_by_obs[str(a["observation_id"])] = a
                for ex in saa_doc.get("excluded_out_of_scope") or ():
                    if isinstance(ex, Mapping) and ex.get("observation_id"):
                        excluded_obs_ids.add(str(ex["observation_id"]))
                if not saa_rel.endswith("-initial.json"):
                    # The account of the finished review replaces what the gate said about its alerts.
                    decision_by_obs = {oid: item for oid, item in decision_by_obs.items() if oid not in saa_by_obs}
                break

        pkg_dir = isr_att.out_dir / "review_packages" / "assembly" / "packages"
        if pkg_dir.is_dir():
            for pf in sorted(pkg_dir.glob("finding_lead-*.json")):
                pdoc = safe_read_json(pf)
                if not isinstance(pdoc, Mapping):
                    continue
                for lm in pdoc.get("lead_menu") or ():
                    if isinstance(lm, Mapping) and lm.get("observation_id"):
                        lead_menu_by_obs[str(lm["observation_id"])] = {
                            **lm,
                            "_package_id": pdoc.get("package_id"),
                        }

    prio_att = find_job_attempt(run_root, "job_review_prioritization", include_inflight=include_inflight)
    if prio_att is not None:
        _record_digest(prio_att.out_dir / "prioritization_documents" / "review-prioritization.json")
        any_producer_present = True

    if not any_producer_present and not obs_rows and not saa_by_obs and not sca_advisories:
        return None

    # Build unified observation set from obs_rows union saa_by_obs union the gate's leads
    gate_lead_ids = {oid for oid, item in decision_by_obs.items() if item.record is not None}
    all_obs_ids = sorted(set(obs_rows) | set(saa_by_obs) | gate_lead_ids)
    primary_code_hits: list[RawSignalHit] = []
    corroborating_low_hits: list[RawSignalHit] = []
    sca_obs_by_cve: dict[str, list[RawSignalHit]] = defaultdict(list)
    sca_rated_lower_by_cve: dict[str, list[RawSignalHit]] = defaultdict(list)
    rated_lower_ids: set[str] = set()

    for oid in all_obs_ids:
        if oid in excluded_obs_ids:
            continue
        ob = obs_rows.get(oid, {})
        pay = ob.get("payload") if isinstance(ob.get("payload"), Mapping) else {}
        common = pay.get("common") if isinstance(pay.get("common"), Mapping) else {}
        saa = saa_by_obs.get(oid, {})
        lm = lead_menu_by_obs.get(oid, {})
        decision = decision_by_obs.get(oid)
        gate_row = decision.record if decision is not None else None

        scanner = str(
            saa.get("scanner")
            or lm.get("scanner")
            or common.get("scanner")
            or pay.get("tool_id")
            or pay.get("tool")
            or pay.get("capability")
            or (gate_row.tools[0] if gate_row is not None and gate_row.tools else "")
        ).strip()
        rule_id = str(
            saa.get("rule_id")
            or lm.get("rule_id")
            or common.get("rule_id")
            or pay.get("rule_id")
            or pay.get("native_rule_id")
            or pay.get("advisory_id")
            or ob.get("name")
            or ""
        ).strip()
        if not scanner and not rule_id:
            continue
        if pay.get("kind") == "native_metadata_citation":
            continue

        # Extract location
        path: str | None = None
        sline: int | None = None
        eline: int | None = None
        if isinstance(saa.get("path"), str) and saa["path"]:
            path = saa["path"]
        if isinstance(saa.get("start_line"), int):
            sline = int(saa["start_line"])

        loc_block = pay.get("location")
        if isinstance(loc_block, Mapping):
            if path is None and isinstance(loc_block.get("path"), str):
                path = loc_block["path"]
            if sline is None and isinstance(loc_block.get("start_line"), int):
                sline = int(loc_block["start_line"])
            if isinstance(loc_block.get("end_line"), int):
                eline = int(loc_block["end_line"])
        if path is None and isinstance(pay.get("target_path"), str):
            path = pay["target_path"]
        if sline is None and isinstance(pay.get("trace"), list) and pay["trace"]:
            last_tr = pay["trace"][-1]
            if isinstance(last_tr, Mapping) and isinstance(last_tr.get("line"), int) and last_tr["line"] > 0:
                sline = int(last_tr["line"])
        if path is None and isinstance(pay.get("flows"), list) and pay["flows"]:
            fl0 = pay["flows"][0]
            fl_loc = fl0.get("location") if isinstance(fl0, Mapping) else None
            if isinstance(fl_loc, Mapping):
                if isinstance(fl_loc.get("path"), str):
                    path = fl_loc["path"]
                if isinstance(fl_loc.get("start_line"), int):
                    sline = int(fl_loc["start_line"])
                if isinstance(fl_loc.get("end_line"), int):
                    eline = int(fl_loc["end_line"])
        if path is None and decision is not None:
            path, gate_line = decision.location
            sline = gate_line if gate_line is not None else sline
        if path:
            path = path.replace("\\", "/").removeprefix("/target/source/").lstrip("./")

        if is_excluded_sast_path(path, catalog_dispositions):
            continue

        cat_raw = str(pay.get("category") or common.get("observation_class") or saa.get("lead_family") or "")
        msg = str(
            lm.get("message")
            or pay.get("message")
            or pay.get("description")
            or ob.get("text")
            or (gate_row.statement if gate_row is not None else "")
            or rule_id
        ).strip()
        # Strip leading rule_id echo from ob.text when duplicated
        if msg.startswith(rule_id + " "):
            msg = msg[len(rule_id) + 1 :].strip()

        passed_as_high = decision is not None and decision.passed_as_high
        if not passed_as_high and is_noise_scanner_rule(scanner, rule_id, category=cat_raw, message=msg):
            continue

        # Severities
        rep_sev_block = common.get("reported_severity")
        rep_sev = str(
            saa.get("reported_severity")
            or lm.get("reported_severity")
            or (rep_sev_block.get("value") if isinstance(rep_sev_block, Mapping) else None)
            or pay.get("severity")
            or "unknown"
        ).strip().lower()
        if rep_sev == "error":
            rep_sev = "high"
        elif rep_sev == "warning":
            rep_sev = "medium"

        triage_val, _triage_rsn = triage_by_obs.get(oid, (None, None))
        ass_sev = str(saa.get("assessed_severity") or triage_val or "").strip().lower() or None
        eff_sev = str(saa.get("effective_severity") or "").strip().lower()
        if not eff_sev:
            eff_sev = ass_sev or rep_sev

        is_high_crit = (
            eff_sev in {"critical", "high"}
            or ass_sev in {"critical", "high"}
            or (not saa_by_obs and not triage_by_obs and rep_sev in {"critical", "high"})
        )
        # If deterministic rule_table explicitly downgraded a noisy rule to low/info (and eff_sev is low/info without model high override), drop
        if ass_sev in {"low", "info"} and eff_sev in {"low", "info"}:
            is_high_crit = False

        display_sev = "critical" if "critical" in {eff_sev, ass_sev or ""} or (not saa_by_obs and rep_sev == "critical") else "high"
        if decision is not None and decision.severity is not None:
            # A rating of this very lead goes before the severity of its rule or tool.
            if is_high_crit and decision.severity not in HIGH_AND_ABOVE:
                rated_lower_ids.add(oid)
            is_high_crit = decision.severity in HIGH_AND_ABOVE
            eff_sev = display_sev = decision.severity

        # Resolve CWE
        cwe_candidates: list[str] = []
        for raw_c in (lm.get("rule_cwe") or ()):
            if (nc := normalize_cwe(str(raw_c))) is not None:
                cwe_candidates.append(nc)
        for k_cwe in ("cwe", "cwe_id", "cwe_ids", "cwes"):
            val_c = pay.get(k_cwe)
            if isinstance(val_c, str) and (nc := normalize_cwe(val_c)):
                cwe_candidates.append(nc)
            elif isinstance(val_c, list):
                for item_c in val_c:
                    if (nc := normalize_cwe(str(item_c))):
                        cwe_candidates.append(nc)
        if not cwe_candidates:
            sc_Lookup = scanner.lower().removeprefix("tool-")
            for key_try in ((sc_Lookup, rule_id), ("clang-static-analyzer", rule_id), ("cppcheck", rule_id), ("infer", rule_id)):
                if key_try in rule_cwe_map:
                    cwe_candidates.extend(rule_cwe_map[key_try])
                    break
        if not cwe_candidates and rule_id in _FALLBACK_RULE_CWES:
            cwe_candidates.append(_FALLBACK_RULE_CWES[rule_id])
        if not cwe_candidates and gate_row is not None:
            cwe_candidates.extend(nc for raw_c in gate_row.weaknesses if (nc := normalize_cwe(raw_c)) is not None)
        if not cwe_candidates and path and sline and (path, sline) in corroborated_cwe_by_loc:
            cwe_candidates.append(corroborated_cwe_by_loc[(path, sline)])
        if not cwe_candidates:
            m_cwe = re.search(r"\bCWE-(\d+)\b", msg, re.IGNORECASE)
            if m_cwe:
                cwe_candidates.append(f"CWE-{int(m_cwe.group(1))}")
        primary_cwe = cwe_candidates[0] if cwe_candidates else None

        # Taint / flow summary
        taint_summary: str | None = None
        if isinstance(pay.get("flows"), list) and pay["flows"]:
            fl_steps = []
            for fl in pay["flows"][:3]:
                if isinstance(fl, Mapping) and isinstance(fl.get("location"), Mapping):
                    fp = str(fl["location"].get("path") or "")
                    fln = fl["location"].get("start_line")
                    if fp:
                        fl_steps.append(f"{fp}:{fln}" if fln else fp)
            if fl_steps:
                taint_summary = " -> ".join(dict.fromkeys(fl_steps))
        if "[" in msg and "](" in msg:
            msg = re.sub(r"\[([^\]]+)\]\(\d+\)", r"\1", msg)
        msg = clean_tracker_str(msg)

        symbol = str(pay.get("procedure") or "").strip() or _lookup_enclosing_symbol(symbol_spans, path, sline)
        tool_lbl = canonical_tool_name(scanner)

        is_sca = (
            cat_raw in {"dependency_advisory", "vulnerability_matching"}
            or scanner in {"native-advisory-lookup", "library-reachability", "tool-cve-bin-tool", "cve-bin-tool", "grype", "tool-grype"}
            or rule_id.upper().startswith("CVE-")
        )
        category_norm = (
            "sca"
            if is_sca
            else "iac"
            if (cat_raw in {"configuration", "config_scanner"} or tool_lbl in {"Trivy", "Checkov"})
            else "sast"
        )

        if is_sca:
            cve_id = str(pay.get("advisory_id") or (rule_id if rule_id.upper().startswith("CVE-") else "")).upper()
            if not cve_id.startswith("CVE-"):
                m_cve = re.search(r"(CVE-\d{4}-\d+)", msg, re.IGNORECASE)
                cve_id = m_cve.group(1).upper() if m_cve else rule_id
            rich_desc = str(pay.get("description") or "").strip()
            combined_desc = f"{msg} {rich_desc}".strip()
            if primary_cwe is None:
                primary_cwe = _infer_cwe_from_cve_description(combined_desc)
            sca_msg = clean_tracker_str(rich_desc if (rich_desc and "a lead, not a confirmed" in msg) else msg)
            if "[" in sca_msg and "](" in sca_msg:
                sca_msg = re.sub(r"\[([^\]]+)\]\(\d+\)", r"\1", sca_msg)
            if is_high_crit or decision is not None:
                (sca_obs_by_cve if is_high_crit else sca_rated_lower_by_cve)[cve_id].append(
                    RawSignalHit(
                        observation_id=oid,
                        scanner=scanner,
                        tool_label=tool_lbl,
                        rule_id=cve_id,
                        category="sca",
                        path=path,
                        start_line=sline,
                        end_line=eline or sline,
                        symbol=symbol,
                        reported_severity=rep_sev,
                        assessed_severity=ass_sev,
                        effective_severity=display_sev,
                        cwe_id=primary_cwe,
                        message=sca_msg,
                        advisory_id=cve_id,
                    )
                )
            continue

        if not path:
            continue

        hit = RawSignalHit(
            observation_id=oid,
            scanner=scanner,
            tool_label=tool_lbl,
            rule_id=rule_id,
            category=category_norm,
            path=path,
            start_line=sline,
            end_line=eline or sline,
            symbol=symbol,
            reported_severity=rep_sev,
            assessed_severity=ass_sev,
            effective_severity=display_sev if is_high_crit else eff_sev,
            cwe_id=primary_cwe,
            message=msg,
            taint_summary=taint_summary,
            is_primary_high_crit=is_high_crit,
        )
        if is_high_crit:
            primary_code_hits.append(hit)
        else:
            corroborating_low_hits.append(hit)

    primary_code_hits = keep_hits(downstream.risk_exceptions, primary_code_hits)
    corroborating_low_hits = keep_hits(downstream.risk_exceptions, corroborating_low_hits)

    # 2. Deduplicate primary code & IaC SAST hits by (path, overlapping/adjacent line ±2, vuln family)
    primary_code_hits.sort(
        key=lambda h: (
            h.path or "",
            h.start_line or 0,
            -SEVERITY_RANK.get(h.effective_severity, 0),
            _TOOL_ORDER.get(h.tool_label, 99),
            h.rule_id,
            h.observation_id,
        )
    )

    clusters: list[list[RawSignalHit]] = []
    for hit in primary_code_hits:
        fam = _dedupe_family_key(hit.rule_id, hit.cwe_id, hit.category)
        placed = False
        for grp in clusters:
            anchor = grp[0]
            if anchor.path != hit.path or anchor.category != hit.category:
                continue
            anchor_fam = _dedupe_family_key(anchor.rule_id, anchor.cwe_id, anchor.category)
            line_a = anchor.start_line or 0
            line_b = hit.start_line or 0
            if anchor.category == "sast":
                same_line = abs(line_a - line_b) <= 2
                same_fam = (anchor_fam == fam) or (anchor.cwe_id and anchor.cwe_id == hit.cwe_id)
                if same_line and same_fam:
                    grp.append(hit)
                    placed = True
                    break
            else:
                # IaC: merge same line & same security control family (e.g. Trivy + Checkov on same Terraform block)
                if abs(line_a - line_b) <= 2 and anchor_fam == fam:
                    grp.append(hit)
                    placed = True
                    break
        if not placed:
            clusters.append([hit])

    # Attach corroborating lower-severity SAST hits (e.g. ClangSA / Cppcheck / Semgrep / OpenGrep on exact same line)
    for low_hit in corroborating_low_hits:
        if low_hit.category != "sast" or low_hit.start_line is None:
            continue
        low_fam = _dedupe_family_key(low_hit.rule_id, low_hit.cwe_id, "sast")
        for grp in clusters:
            anchor = grp[0]
            if anchor.category != "sast" or anchor.path != low_hit.path or anchor.start_line is None:
                continue
            anchor_fam = _dedupe_family_key(anchor.rule_id, anchor.cwe_id, "sast")
            if abs(anchor.start_line - low_hit.start_line) <= 2 and (
                low_fam == anchor_fam or low_fam == "mem_bounds_write" and anchor_fam == "mem_bounds_write"
            ):
                grp.append(low_hit)
                break

    # 3. Build Reachable High/Critical Dependency / SCA clusters from DepIntel sca_reachability + sca_obs_by_cve
    sca_clusters: list[dict[str, Any]] = []
    all_cve_ids = sorted(set(sca_advisories) | set(sca_obs_by_cve))
    for cve_id in all_cve_ids:
        adv = sca_advisories.get(cve_id)
        obs_list = sca_obs_by_cve.get(cve_id, [])

        # Determine reachability and severity
        if adv is not None:
            reach = str(adv.get("reachability") or "")
            if reach in {"unreachable_in_target", "transitive_only"} and not adv.get("direct"):
                continue
            adv_sev = str(adv.get("severity") or "").strip().lower()
            if adv_sev not in {"critical", "high"}:
                if not any(h.effective_severity in {"critical", "high"} for h in obs_list):
                    continue
                adv_sev = "critical" if any(h.effective_severity == "critical" for h in obs_list) else "high"
            # The advisory is listed for its own severity. What the gate said about its leads belongs to the row.
            obs_list = obs_list or sca_rated_lower_by_cve.get(cve_id, [])
            pkg_name = str(adv.get("package_name") or "")
            pkg_ver = str(adv.get("package_version") or "")
            pkg_coord = f"{pkg_name}@{pkg_ver}" if pkg_name and pkg_ver else (pkg_name or str(adv.get("purl") or cve_id))
            call_sites_raw = [
                cs for cs in (adv.get("call_sites") or ())
                if isinstance(cs, Mapping)
                and isinstance(cs.get("path"), str)
                and not is_excluded_sast_path(str(cs["path"]), catalog_dispositions)
            ]
            call_site_strs = [
                f"{cs['path']}:{cs['line']}" if cs.get("line") else str(cs["path"])
                for cs in call_sites_raw
            ]
            primary_cs = call_sites_raw[0] if call_sites_raw else None
            primary_path = str(primary_cs["path"]) if primary_cs else None
            primary_line = int(primary_cs["line"]) if primary_cs and isinstance(primary_cs.get("line"), int) else None
            header_sym = str(primary_cs.get("symbol") or "") if primary_cs else ""
            symbol_display = f"{pkg_coord} ({header_sym})" if header_sym else pkg_coord
        else:
            if not obs_list:
                continue
            # Only include SCA observations without sca-reachability if reachable or no reachability exclusion
            adv_sev = "critical" if any(h.effective_severity == "critical" for h in obs_list) else "high"
            pkg_coord = cve_id
            m_pkg = re.search(r"affects\s+([A-Za-z0-9_.-]+@[0-9A-Za-z_.-]+)", obs_list[0].message)
            if m_pkg:
                pkg_coord = m_pkg.group(1)
            reach = "advisory_matched"
            call_site_strs = []
            primary_path = obs_list[0].path
            primary_line = obs_list[0].start_line
            symbol_display = pkg_coord

        tools = ["DepIntel"]
        for h in obs_list:
            if h.tool_label not in tools:
                tools.append(h.tool_label)
        tools.sort(key=lambda t: (_TOOL_ORDER.get(t, 99), t))

        cwe_id = next((h.cwe_id for h in obs_list if h.cwe_id), None)
        desc = next((h.message for h in obs_list if h.message and "version string matched" not in h.message), None)
        if not desc and obs_list:
            desc = obs_list[0].message
        if not desc:
            desc = f"{cve_id} in reachable native/first-party dependency {pkg_coord} ({reach})."
        if cwe_id is None:
            cwe_id = _infer_cwe_from_cve_description(desc)

        sca_clusters.append({
            "cve_id": cve_id,
            "severity": adv_sev,
            "pkg_coord": pkg_coord,
            "reachability": reach,
            "tools": tools,
            "rule_ids": [cve_id],
            "path": primary_path,
            "line": primary_line,
            "symbol": symbol_display,
            "call_sites": call_site_strs,
            "cwe_id": cwe_id,
            "message": desc,
            "observation_ids": [h.observation_id for h in obs_list],
        })

    sca_clusters = keep_dependencies(downstream.risk_exceptions, sca_clusters)

    # 4. Assemble unified FindingRows with live 3-state status resolution
    finding_rows: list[dict[str, Any]] = []
    all_tools_present: set[str] = set()
    all_components_present: set[str] = set()
    all_categories_present: set[str] = set()
    all_asvs_sections: set[str] = set()
    asvs_mapped = 0
    asvs_no_link = 0
    asvs_no_cwe = 0

    poc_joiner = build_poc_outcome_joiner(
        run_root,
        downstream,
        include_inflight=include_inflight,
        source_digests=source_digests,
    )

    def _resolve_row_status(
        obs_ids: Sequence[str],
        *,
        row_path: str | None = None,
        row_line: int | None = None,
        row_cwe: str | None = None,
        extra_locations: Sequence[str] = (),
        is_sca: bool = False,
        reachability: str | None = None,
    ) -> dict[str, Any]:
        # Resolve observation statuses, propagating canonical_observation_id when deduplicated in ISR
        statuses = []
        decisions: list[LeadDecision | None] = []       # of the leads that no later source says anything about
        admitted_expected = 0
        for oid in obs_ids:
            saa_entry = saa_by_obs.get(oid)
            is_admitted = bool(saa_entry.get("admitted")) if isinstance(saa_entry, Mapping) else True
            if is_admitted:
                admitted_expected += 1
            st = downstream.obs_status.get(oid)
            if st is None and isinstance(saa_entry, Mapping) and saa_entry.get("canonical_observation_id"):
                st = downstream.obs_status.get(str(saa_entry["canonical_observation_id"]))
            if st is not None:
                statuses.append(st)
                continue
            canonical = str(saa_entry.get("canonical_observation_id") or "") if isinstance(saa_entry, Mapping) else ""
            decisions.append(decision_by_obs.get(oid) or decision_by_obs.get(canonical))

        claim_ids: list[str] = []
        finding_ids: list[str] = []
        pkg_ids: list[str] = []
        for st in statuses:
            if st.package_id and st.package_id not in pkg_ids:
                pkg_ids.append(st.package_id)
            for c in st.claim_ids:
                if c not in claim_ids:
                    claim_ids.append(c)
            for f in st.finding_ids:
                if f not in finding_ids:
                    finding_ids.append(f)

        loc_candidates: list[str | tuple[str | None, int | None]] = []
        if row_path:
            loc_candidates.append((row_path, row_line))
        loc_candidates.extend(extra_locations)
        obs_poc = best_poc_status([st.poc_status for st in statuses])

        def _joined_enrichment() -> dict[str, Any]:
            resolved = poc_joiner.resolve(
                claim_ids=claim_ids,
                finding_ids=finding_ids,
            )
            poc_st = best_poc_status([obs_poc, resolved])
            if poc_st is None and poc_joiner.is_omitted(claim_ids=claim_ids, finding_ids=finding_ids):
                poc_det = poc_joiner.resolve_detail(
                    claim_ids=claim_ids,
                    finding_ids=finding_ids,
                    downstream=downstream,
                )
                poc_omitted = True
            else:
                poc_det = poc_joiner.resolve_detail(
                    claim_ids=claim_ids,
                    finding_ids=finding_ids,
                    fallback_status=poc_st,
                    downstream=downstream,
                )
                poc_omitted = bool(poc_det.get("omitted_by_budget")) if isinstance(poc_det, Mapping) else False
            return {
                "poc_status": poc_st,
                "poc_omitted_by_budget": poc_omitted,
                "poc_detail": poc_det,
                "remediation": downstream.resolve_remediation(claim_ids=claim_ids, finding_ids=finding_ids),
                "dossier_sources": downstream.resolve_dossier_sources(claim_ids=claim_ids, finding_ids=finding_ids),
            }

        enriched = _joined_enrichment()

        if any(st.status == STATUS_REAL_ISSUE for st in statuses):
            win = next(st for st in statuses if st.status == STATUS_REAL_ISSUE)
            return {
                "status": STATUS_REAL_ISSUE,
                "live_stage": win.stage,
                "package_ids": pkg_ids,
                "claim_ids": claim_ids,
                "finding_ids": finding_ids,
                "verifier_stance": win.verifier_stance,
                "blue_stance": win.blue_stance,
                "judge_verdict": win.judge_verdict,
                "adjudicated_state": win.adjudicated_state,
                **enriched,
                "rationale": normalize_redacted_text(win.rationale),
            }

        target_count = max(1, admitted_expected) if saa_by_obs else len(obs_ids)
        if (
            statuses
            and len(statuses) >= target_count
            and not any(decisions)
            and all(st.status == STATUS_NOT_AN_ISSUE for st in statuses)
        ):
            win = statuses[0]
            return {
                "status": STATUS_NOT_AN_ISSUE,
                "live_stage": win.stage,
                "package_ids": pkg_ids,
                "claim_ids": claim_ids,
                "finding_ids": finding_ids,
                "verifier_stance": win.verifier_stance,
                "blue_stance": win.blue_stance,
                "judge_verdict": win.judge_verdict,
                "adjudicated_state": win.adjudicated_state,
                **enriched,
                "rationale": normalize_redacted_text(win.rationale),
            }

        # Symbol-reachable CVE confirmed directly by Dependency Intelligence call-graph analysis
        if is_sca and reachability == "symbol_reachable" and not any(st.status == STATUS_NOT_AN_ISSUE for st in statuses):
            return {
                "status": STATUS_REAL_ISSUE,
                "live_stage": "depintel_symbol_reachable",
                "package_ids": pkg_ids,
                "claim_ids": claim_ids,
                "finding_ids": finding_ids,
                "verifier_stance": "symbol_reachable",
                "blue_stance": None,
                "judge_verdict": None,
                "adjudicated_state": "symbol_reachable",
                **enriched,
                "rationale": "Vulnerable symbol call chain verified reachable from first-party target code.",
            }

        non_refuted = [st for st in statuses if st.status != STATUS_NOT_AN_ISSUE]
        win = non_refuted[0] if non_refuted else (statuses[0] if statuses else None)
        pending_stage = (
            win.stage
            if (win is not None and win.status != STATUS_NOT_AN_ISSUE)
            else ("queued_for_isr" if downstream.isr_attempt is None else "in_review_queue")
        )
        rationale = win.rationale if win else None
        if (win is None or win.status == STATUS_NOT_AN_ISSUE) and (gate_says := most_open(decisions)) is not None:
            pending_stage, rationale = gate_says.stage, gate_says.rationale
        return {
            "status": STATUS_UNDETERMINED,
            "live_stage": pending_stage,
            "package_ids": pkg_ids,
            "claim_ids": claim_ids,
            "finding_ids": finding_ids,
            "verifier_stance": win.verifier_stance if win else None,
            "blue_stance": win.blue_stance if win else None,
            "judge_verdict": win.judge_verdict if win else None,
            "adjudicated_state": win.adjudicated_state if win else None,
            **enriched,
            "rationale": normalize_redacted_text(rationale),
        }

    # Add SAST & IaC clusters
    for grp in clusters:
        primary_hits = [h for h in grp if h.is_primary_high_crit] or grp
        sev = "critical" if any(h.effective_severity == "critical" for h in primary_hits) else "high"
        tools = sorted({h.tool_label for h in grp}, key=lambda t: (_TOOL_ORDER.get(t, 99), t))
        rule_ids = list(dict.fromkeys(h.rule_id for h in grp if h.rule_id))
        cwes = list(dict.fromkeys(h.cwe_id for h in grp if h.cwe_id))
        primary_cwe = cwes[0] if cwes else None
        best_hit = sorted(
            primary_hits,
            key=lambda h: (-SEVERITY_RANK.get(h.effective_severity, 0), _TOOL_ORDER.get(h.tool_label, 99)),
        )[0]
        path = best_hit.path or ""
        sline = best_hit.start_line
        symbol = next((h.symbol for h in grp if h.symbol), None)
        taint = next((h.taint_summary for h in grp if h.taint_summary), None)
        obs_ids = list(dict.fromkeys(h.observation_id for h in primary_hits))
        all_obs_in_grp = list(dict.fromkeys(h.observation_id for h in grp))

        vuln_class = (
            _VULN_CLASS_BY_CWE.get(primary_cwe or "", "")
            or ("IaC & Container Security" if best_hit.category == "iac" else "Source SAST Security")
        )
        comp = _component_label_for_path(path)
        asvs_attr, asvs_html = crosswalk.data_attr_and_html(cwes or None)
        if not cwes:
            asvs_no_cwe += 1
        elif asvs_attr == "no-link":
            asvs_no_link += 1
        else:
            asvs_mapped += 1
            for s in asvs_attr.split("|"):
                all_asvs_sections.add(s)

        grp_extra_locs = [
            f"{h.path}:{h.start_line}"
            for h in grp
            if h.path and h.start_line and (h.path != path or h.start_line != sline)
        ]
        live_info = _resolve_row_status(
            obs_ids,
            row_path=path,
            row_line=sline,
            row_cwe=primary_cwe,
            extra_locations=grp_extra_locs,
        )
        for t in tools:
            all_tools_present.add(t)
        all_components_present.add(comp)
        all_categories_present.add(vuln_class)

        loc_display = f"{path}:{sline}" if sline else path
        finding_rows.append({
            "kind": best_hit.category,
            "source_label": "IaC Security" if best_hit.category == "iac" else "First-Party SAST",
            "severity": sev,
            "status": live_info["status"],
            "status_label": STATUS_LABELS[live_info["status"]],
            "live_stage": live_info["live_stage"],
            "component": comp,
            "path": path,
            "line": sline,
            "location": loc_display,
            "symbol": symbol,
            "tools": tools,
            "rule_ids": rule_ids,
            "cwe_id": primary_cwe,
            "all_cwes": cwes,
            "vuln_class": vuln_class,
            "summary": best_hit.message,
            "taint_summary": taint,
            "call_sites": [],
            "asvs_data": asvs_attr,
            "asvs_html": asvs_html,
            "asvs_sections": [] if asvs_attr in ("no-link", "no-cwe") else asvs_attr.split("|"),
            "raw_alert_count": len(all_obs_in_grp),
            "observation_ids": all_obs_in_grp,
            **{k: v for k, v in live_info.items() if k not in ("status", "live_stage")},
        })

    # Add Reachable Critical/High SCA clusters
    for sc_item in sca_clusters:
        cwe_id = sc_item["cwe_id"]
        cwes = [cwe_id] if cwe_id else []
        asvs_attr, asvs_html = crosswalk.data_attr_and_html(cwes or None)
        if not cwes:
            asvs_no_cwe += 1
        elif asvs_attr == "no-link":
            asvs_no_link += 1
        else:
            asvs_mapped += 1
            for s in asvs_attr.split("|"):
                all_asvs_sections.add(s)

        live_info = _resolve_row_status(
            sc_item["observation_ids"],
            row_path=sc_item["path"],
            row_line=sc_item["line"],
            row_cwe=cwe_id,
            extra_locations=sc_item["call_sites"],
            is_sca=True,
            reachability=sc_item["reachability"],
        )
        comp = _component_label_for_path(sc_item["path"]) if sc_item["path"] else "dependencies"
        vuln_class = "Reachable Dependency / SCA"
        for t in sc_item["tools"]:
            all_tools_present.add(t)
        all_components_present.add(comp)
        all_categories_present.add(vuln_class)

        loc_display = (
            f"{sc_item['path']}:{sc_item['line']}"
            if sc_item["path"] and sc_item["line"]
            else (sc_item["path"] or sc_item["pkg_coord"])
        )
        finding_rows.append({
            "kind": "sca",
            "source_label": "Dependency Intelligence / SCA",
            "severity": sc_item["severity"],
            "status": live_info["status"],
            "status_label": STATUS_LABELS[live_info["status"]],
            "live_stage": live_info["live_stage"],
            "component": comp,
            "path": sc_item["path"],
            "line": sc_item["line"],
            "location": loc_display,
            "symbol": sc_item["symbol"],
            "tools": sc_item["tools"],
            "rule_ids": sc_item["rule_ids"],
            "cwe_id": cwe_id,
            "all_cwes": cwes,
            "vuln_class": vuln_class,
            "summary": sc_item["message"],
            "taint_summary": f"direct_include ({len(sc_item['call_sites'])} site{'s' if len(sc_item['call_sites']) != 1 else ''})"
            if sc_item["call_sites"]
            else sc_item["reachability"],
            "call_sites": sc_item["call_sites"],
            "asvs_data": asvs_attr,
            "asvs_html": asvs_html,
            "asvs_sections": [] if asvs_attr in ("no-link", "no-cwe") else asvs_attr.split("|"),
            "raw_alert_count": max(1, len(sc_item["observation_ids"])),
            "observation_ids": sc_item["observation_ids"],
            **{k: v for k, v in live_info.items() if k not in ("status", "live_stage")},
        })

    # Deterministic sort: CRITICAL before HIGH, then Real issue -> Undetermined -> Not an issue, then file:line, then rule_id
    status_sort_rank = {STATUS_REAL_ISSUE: 0, STATUS_UNDETERMINED: 1, STATUS_NOT_AN_ISSUE: 2}
    finding_rows.sort(
        key=lambda r: (
            -SEVERITY_RANK.get(r["severity"], 0),
            status_sort_rank.get(r["status"], 9),
            0 if r["kind"] == "sast" else (1 if r["kind"] == "sca" else 2),
            r["path"] or "zzzz",
            r["line"] or 0,
            cwe_numeric_key(r["cwe_id"]),
            r["rule_ids"][0] if r["rule_ids"] else "",
        )
    )
    for idx, row in enumerate(finding_rows, start=1):
        row["finding_number"] = idx

    status_counts = Counter(r["status"] for r in finding_rows)
    sev_counts = Counter(r["severity"] for r in finding_rows)
    tool_counts: Counter[str] = Counter()
    for r in finding_rows:
        for t in r["tools"]:
            tool_counts[t] += 1
    class_counts = Counter(r["vuln_class"] for r in finding_rows)
    raw_alerts_merged = sum(int(r["raw_alert_count"]) for r in finding_rows)
    rated_lower_ids.difference_update(oid for r in finding_rows for oid in r["observation_ids"])

    for rel_name, sha in downstream.source_digests.items():
        source_digests.setdefault(rel_name, sha)

    json_doc: dict[str, Any] = {
        "schema": CRITICAL_SAST_TRACKER_SCHEMA,
        "run_id": run_meta.run_id,
        "dagster_run_id": run_meta.dagster_run_id,
        "profile": run_meta.profile,
        "observed_at": observed_at,
        "stage": downstream.stage,
        "include_inflight": include_inflight,
        "summary": {
            "total_findings": len(finding_rows),
            "raw_corroborating_alerts": raw_alerts_merged,
            "critical": int(sev_counts.get("critical", 0)),
            "high": int(sev_counts.get("high", 0)),
            "real_issue": int(status_counts.get(STATUS_REAL_ISSUE, 0)),
            "not_an_issue": int(status_counts.get(STATUS_NOT_AN_ISSUE, 0)),
            "undetermined": int(status_counts.get(STATUS_UNDETERMINED, 0)),
            "corroborated_multi_tool": sum(1 for r in finding_rows if len(r["tools"]) >= 2),
            "reachable_sca": sum(1 for r in finding_rows if r["kind"] == "sca"),
            "not_listed_rated_lower": len(rated_lower_ids),
            "asvs_mapped": asvs_mapped,
            "asvs_no_exact_link": asvs_no_link,
            "asvs_no_cwe": asvs_no_cwe,
        },
        "source_digests": {
            "artifacts": dict(sorted(source_digests.items())),
            "asvs_modes": {
                "path": crosswalk.modes_rel_path,
                "sha256": crosswalk.modes_sha256,
            },
        },
        "findings": [
            {k: v for k, v in row.items() if k != "asvs_html"}
            for row in finding_rows
        ],
    }

    html_text = _render_critical_sast_html(
        json_doc=json_doc,
        finding_rows=finding_rows,
        tool_counts=tool_counts,
        class_counts=class_counts,
        all_tools=sorted(all_tools_present, key=lambda t: (_TOOL_ORDER.get(t, 99), t)),
        all_components=sorted(all_components_present),
        all_categories=sorted(all_categories_present),
        all_asvs_sections=all_asvs_sections,
        crosswalk=crosswalk,
    )
    return json_doc, html_text


def _render_sast_record_details(row: Mapping[str, Any]) -> str:
    rules_html = ", ".join(f"<code>{esc(r)}</code>" for r in row["rule_ids"])
    obs_html = ", ".join(f"<code>{esc(o[:28])}...</code>" if len(o) > 32 else f"<code>{esc(o)}</code>" for o in row["observation_ids"][:4])
    if len(row["observation_ids"]) > 4:
        obs_html += f" (+{len(row['observation_ids']) - 4} more)"

    taint_line = f"<br><strong>Flow / reachability:</strong> <code>{esc(row['taint_summary'])}</code>" if row.get("taint_summary") else ""
    cs_line = ""
    if row.get("call_sites"):
        cs_line = "<br><strong>First-party include / call sites:</strong> " + ", ".join(
            f"<code>{esc(c)}</code>" for c in row["call_sites"][:6]
        )

    live_bits: list[str] = [
        f"<strong>Live status:</strong> {esc(row['status_label'])} (<code>{esc(row['live_stage'])}</code>)"
    ]
    if row.get("verifier_stance"):
        live_bits.append(f"Verifier: <code>{esc(row['verifier_stance'])}</code>")
    if row.get("blue_stance"):
        live_bits.append(f"Blue refuter: <code>{esc(row['blue_stance'])}</code>")
    if row.get("judge_verdict"):
        live_bits.append(f"Judge: <code>{esc(row['judge_verdict'])}</code>")
    if row.get("adjudicated_state"):
        live_bits.append(f"Adjudication: <code>{esc(row['adjudicated_state'])}</code>")
    if row.get("poc_status"):
        live_bits.append(f"PoC: <code>{esc(row['poc_status'])}</code>")
    if row.get("remediation"):
        rem_st = row["remediation"].get("validation_status") or row["remediation"].get("plan_status")
        if rem_st:
            live_bits.append(f"Remediation: <code>{esc(rem_st)}</code>")
    if row.get("package_ids"):
        live_bits.append("Lead package: " + ", ".join(f"<code>{esc(p)}</code>" for p in row["package_ids"][:2]))
    if row.get("claim_ids"):
        live_bits.append("Claim: " + ", ".join(f"<code>{esc(c)}</code>" for c in row["claim_ids"][:2]))
    if row.get("finding_ids"):
        live_bits.append("Finding: " + ", ".join(f"<code>{esc(f)}</code>" for f in row["finding_ids"][:2]))

    rat_html = f"<br><strong>Review rationale:</strong> {esc(row['rationale'])}" if row.get("rationale") else ""
    poc_html = render_poc_details_html(row.get("poc_detail"))
    rem_html = render_remediation_details_html(row.get("remediation"))
    src_html = render_dossier_sources_html(row.get("dossier_sources"))

    return (
        "<details><summary>Record</summary>"
        f"<p><strong>Source lane:</strong> {esc(row['source_label'])} &middot; "
        f"<strong>Merged alerts:</strong> <b>{int(row['raw_alert_count'])}</b><br>"
        f"<strong>Rule IDs:</strong> {rules_html}{taint_line}{cs_line}</p>"
        f"<p>{'<br>'.join(live_bits)}{rat_html}</p>"
        f"{poc_html}{rem_html}{src_html}"
        f"<p><strong>Observations:</strong> {obs_html}</p>"
        "</details>"
    )


def _render_critical_sast_html(
    *,
    json_doc: Mapping[str, Any],
    finding_rows: Sequence[Mapping[str, Any]],
    tool_counts: Counter[str],
    class_counts: Counter[str],
    all_tools: Sequence[str],
    all_components: Sequence[str],
    all_categories: Sequence[str],
    all_asvs_sections: set[str],
    crosswalk: AsvsCrosswalk,
) -> str:
    summary = json_doc["summary"]
    total = int(summary["total_findings"])
    raw_total = int(summary["raw_corroborating_alerts"])
    crit_cnt = int(summary["critical"])
    high_cnt = int(summary["high"])
    real_cnt = int(summary["real_issue"])
    no_cnt = int(summary["not_an_issue"])
    unk_cnt = int(summary["undetermined"])
    multi_cnt = int(summary["corroborated_multi_tool"])
    sca_cnt = int(summary["reachable_sca"])

    run_id = str(json_doc["run_id"])
    profile = str(json_doc.get("profile") or "default")
    stage = str(json_doc.get("stage") or "initialized")
    observed_at = str(json_doc.get("observed_at") or "")
    dagster_str = str(json_doc.get("dagster_run_id") or "unavailable")

    status_bars = [
        (STATUS_LABELS[STATUS_REAL_ISSUE], real_cnt, "bar-real"),
        (STATUS_LABELS[STATUS_NOT_AN_ISSUE], no_cnt, "bar-no"),
        (STATUS_LABELS[STATUS_UNDETERMINED], unk_cnt, "bar-unk"),
    ]
    tool_bars = [(k, v, None) for k, v in sorted(tool_counts.items(), key=lambda kv: (-kv[1], kv[0]))]
    class_bars = [(k, v, None) for k, v in sorted(class_counts.items(), key=lambda kv: (-kv[1], kv[0]))]

    status_options = '<option value="">All</option>' + "".join(
        f'<option value="{esc(st)}">{esc(STATUS_LABELS[st])}</option>' for st in STATUS_ORDER
    )
    sev_options = '<option value="">All</option><option value="critical">CRITICAL</option><option value="high">HIGH</option>'
    tool_options = '<option value="">All</option>' + "".join(f"<option>{esc(t)}</option>" for t in all_tools)
    comp_options = '<option value="">All</option>' + "".join(f"<option>{esc(c)}</option>" for c in all_components)
    cat_options = '<option value="">All</option>' + "".join(f"<option>{esc(c)}</option>" for c in all_categories)
    asvs_options = render_asvs_select_options(crosswalk, all_asvs_sections)

    tr_lines: list[str] = []
    for row in finding_rows:
        fid = int(row["finding_number"])
        tools_attr = "|".join(row["tools"])
        tools_chips = "".join(f'<span class="tool-chip">{esc(t)}</span>' for t in row["tools"])
        sym_html = f"<br><small><code>{esc(row['symbol'])}</code></small>" if row.get("symbol") else ""
        cwe_html = f"<br><small>{esc(row['cwe_id'])}</small>" if row.get("cwe_id") else '<br><small class="muted">No CWE</small>'
        primary_rule = row["rule_ids"][0] if row["rule_ids"] else ""
        extra_rules = f" (+{len(row['rule_ids']) - 1})" if len(row["rule_ids"]) > 1 else ""
        rule_badge = f"<small class=\"muted\"><code>{esc(primary_rule)}</code>{esc(extra_rules)}</small><br>" if primary_rule else ""
        status_chips = render_status_chips_html(row.get("poc_status"), row.get("remediation"))

        tr_lines.append(
            f'<tr id="sast-{fid}" data-status="{esc(row["status"])}" '
            f'data-severity="{esc(row["severity"])}" data-tools="{esc(tools_attr)}" '
            f'data-component="{esc(row["component"])}" data-category="{esc(row["vuln_class"])}" '
            f'data-asvs="{esc(row["asvs_data"])}">'
            f'<td class="num"><a href="#sast-{fid}">{fid}</a></td>'
            f"<td>{render_status_pill(str(row['status']))}{status_chips}</td>"
            f"<td>{render_sev_pill(str(row['severity']))}</td>"
            f'<td class="area"><code>{esc(row["location"])}</code>{sym_html}</td>'
            f"<td>{tools_chips}</td>"
            f"<td>{rule_badge}{esc(row['summary'])}{_render_sast_record_details(row)}</td>"
            f"<td>{esc(row['vuln_class'])}{cwe_html}</td>"
            f'<td class="asvs-cell">{row["asvs_html"]}</td></tr>'
        )

    digests = json_doc["source_digests"]
    digest_items: list[str] = []
    for rel_name, sha in sorted((digests.get("artifacts") or {}).items()):
        digest_items.append(f"<li><code>{esc(rel_name)}</code><br><code>{esc(sha)}</code></li>")
    modes_info = digests.get("asvs_modes")
    if isinstance(modes_info, Mapping) and modes_info.get("sha256"):
        digest_items.append(
            f"<li><code>{esc(modes_info['path'])}</code><br><code>{esc(modes_info['sha256'])}</code></li>"
        )

    return "\n".join([
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<meta name="color-scheme" content="light dark"><title>{total} High / Critical SAST &amp; SCA findings | {esc(run_id)}</title>',
        "<style>",
        tracker_stylesheet(),
        "</style></head><body><main>",
        f'<header><div class="eyebrow">High / Critical SAST &amp; Reachable SCA &middot; {esc(profile)} &middot; Run {esc(run_id)}</div>',
        f"<h1>{total} High / Critical SAST &amp; SCA findings</h1>",
        f"<p>Signal-only first-party static analysis, IaC security, and reachable dependency advisories ({raw_total} "
        f"corroborating scanner hits deduplicated into {total} distinct leads; {multi_cnt} corroborated by 2+ tools; "
        f"{sca_cnt} reachable High/Critical dependency CVEs). Vendored/test paths and stylistic/performance lint rules are excluded.</p></header>",
        '<div class="stats">'
        f'<div class="stat-real"><strong>{real_cnt}</strong>{esc(STATUS_LABELS[STATUS_REAL_ISSUE])}</div>'
        f'<div class="stat-no"><strong>{no_cnt}</strong>{esc(STATUS_LABELS[STATUS_NOT_AN_ISSUE])}</div>'
        f'<div class="stat-unk"><strong>{unk_cnt}</strong>{esc(STATUS_LABELS[STATUS_UNDETERMINED])}</div>'
        f"<div><strong>{crit_cnt} / {high_cnt}</strong>CRITICAL / HIGH</div>"
        f"<div><strong>{raw_total} &rarr; {total}</strong>alerts &rarr; deduplicated</div>"
        f"<div><strong>{multi_cnt}</strong>multi-tool corroborated</div>"
        "</div>",
        (
            f'<p class="note"><strong>Progressive SAST &amp; SCA verification tracker.</strong> Stage: <code>{esc(stage)}</code>. '
            if is_epoch_placeholder(observed_at)
            else f'<p class="note"><strong>Progressive SAST &amp; SCA verification tracker.</strong> Observed at {esc(observed_at)} (stage: <code>{esc(stage)}</code>). '
        )
        + "Each deduplicated lead updates live across ISR lead triage, Red/Blue/Verifier/Judge "
        "review cells, R5 claim-ledger adjudication, PoC generation, and final report publication.</p>",
        f'<nav><a href="#breakdown">Signal breakdown</a> &nbsp;&middot;&nbsp; <a href="#inventory">Go to the {total} findings</a> '
        '&nbsp;&middot;&nbsp; <a href="#sources">Sources and filtering rules</a></nav>',
        '<h2 id="breakdown">Status, corroborating tools, and vulnerability classes</h2>'
        '<div class="columns">',
        render_bar_column("Live verification status", status_bars),
        render_bar_column("Corroborating scanners / tools", tool_bars),
        render_bar_column("Vulnerability class", class_bars),
        '</div><h2 id="inventory">High / Critical SAST &amp; SCA inventory</h2>',
        "<p>Rows are ordered by severity (<code>CRITICAL</code> first, then <code>HIGH</code>), live verification status, "
        "and source location. Overlapping scanner hits on the same file, line span, and weakness class are merged into a single "
        "lead showing all corroborating tools. Expand <em>Record</em> for rule IDs, taint/reachability traces, first-party "
        "include sites, and live ISR / PoC / Final Report decisions.</p>",
        f"<p><strong>ASVS mapping:</strong> {int(summary['asvs_mapped'])} of {total} findings map to an ASVS 5.0.0 control "
        f"area via exact CWE match in <code>asvs-5.0.0-r2/modes.tsv</code>; {int(summary['asvs_no_exact_link'])} have a CWE "
        f"with no exact link and {int(summary['asvs_no_cwe'])} have no CWE assigned.</p>",
        '<div class="filters" id="filters" hidden>'
        '<label>Search<input id="search" type="search" placeholder="File, symbol, rule, CVE, CWE or text"></label>',
        f'<label>Status<select id="status">{status_options}</select></label>',
        f'<label>Severity<select id="severity">{sev_options}</select></label>',
        f'<label>Tool<select id="tool">{tool_options}</select></label>',
        f'<label>Component<select id="component">{comp_options}</select></label>',
        f'<label>Class<select id="category">{cat_options}</select></label>',
        f'<label>ASVS control area<select id="asvs">{asvs_options}</select></label>',
        f'<button type="button" id="reset">Reset</button></div><p id="shown" role="status">Showing all {total} findings.</p>',
        '<div class="scroll"><table><caption class="muted">One row per deduplicated High / Critical SAST or reachable SCA finding</caption>'
        '<thead><tr><th scope="col">#</th><th scope="col">Status</th><th scope="col">Severity</th>'
        '<th scope="col">Location / symbol</th><th scope="col">Corroborating tools</th>'
        '<th scope="col">Finding &amp; taint / reachability summary</th>'
        '<th scope="col">Class / CWE</th><th scope="col">ASVS 5.0.0 control area</th></tr></thead><tbody>',
        *tr_lines,
        '</tbody></table></div><footer><h2 id="sources">Sources and filtering rules</h2>',
        f"<p>Application run <code>{esc(run_id)}</code> &middot; Dagster dispatch <code>{esc(dagster_str)}</code> &middot; "
        f"Tracker stage <code>{esc(stage)}</code>.</p>",
        "<p><strong>Signal-only noise exclusions:</strong> Excludes all <code>third_party/</code>, <code>vendor/</code>, "
        "<code>extern/</code>, and test/mock/fixture/sample paths; excludes non-scanner threat-model / control prompts; "
        "excludes stylistic, maintainability, const-ref, unnecessary-copy, dead-store, shebang, and CERT language-lawyer "
        "lint rules (e.g., Infer <code>PULSE_CONST_REFABLE</code> / <code>DEAD_STORE</code>, <code>clang-tidy</code> "
        "<code>readability-*</code> / <code>modernize-*</code> / <code>performance-*</code>, CodeQL CERT ordering/naming/"
        "exception/<code>operator[]</code> rules), unless the lead passed the lead gate with a High or Critical rating; and "
        "excludes Low/Medium/Info alerts not triaged as High or Critical. While the review runs, a lead's own rating "
        "goes before the severity of its rule or tool. For that, "
        f"{int(summary['not_listed_rated_lower'])} alert(s) with a High or Critical tool or rule severity are not "
        "listed: they were rated lower, which does not say that they are false or safe.</p>",
        "<details><summary>Published source files and SHA-256 digests</summary><ul>",
        *digest_items,
        "</ul></details></footer></main>",
        "<script>",
        'const $=id=>document.getElementById(id), rows=Array.from(document.querySelectorAll("tbody tr"));',
        f"const TOTAL={total};",
        'function filter(){const query=$("search").value.trim().toLowerCase();let n=0;',
        '  for(const row of rows){const keep=["status","severity","component","category"].every(k=>!$(k).value||row.dataset[k]===$(k).value)'
        '&&(!$("tool").value||row.dataset.tools.split("|").filter(Boolean).includes($("tool").value))'
        '&&(!$("asvs").value||row.dataset.asvs.split("|").includes($("asvs").value))'
        '&&row.textContent.toLowerCase().includes(query);row.hidden=!keep;if(keep)n++;}',
        '  $("shown").textContent=n===TOTAL?`Showing all ${TOTAL} findings.`:`Showing ${n} of ${TOTAL} findings.`;}',
        '$("filters").hidden=false;for(const k of ["status","severity","tool","component","category","asvs"])$(k).addEventListener("change",filter);',
        '$("search").addEventListener("input",filter);$("reset").addEventListener("click",()=>{for(const k of ["search","status","severity","tool","component","category","asvs"])$(k).value="";filter();});',
        "</script></body></html>",
    ]) + "\n"

FALLBACK_RULE_CWES = _FALLBACK_RULE_CWES
