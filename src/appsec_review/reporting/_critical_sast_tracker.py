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
    cwe_numeric_key,
    esc,
    find_job_attempt,
    load_rule_cwe_map,
    open_sqlite_readonly,
    render_asvs_select_options,
    render_bar_column,
    render_sev_pill,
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
    if "null pointer dereference" in low:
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

    # Build unified observation set from obs_rows union saa_by_obs
    all_obs_ids = sorted(set(obs_rows) | set(saa_by_obs))
    primary_code_hits: list[RawSignalHit] = []
    corroborating_low_hits: list[RawSignalHit] = []
    sca_obs_by_cve: dict[str, list[RawSignalHit]] = defaultdict(list)

    for oid in all_obs_ids:
        if oid in excluded_obs_ids:
            continue
        ob = obs_rows.get(oid, {})
        pay = ob.get("payload") if isinstance(ob.get("payload"), Mapping) else {}
        common = pay.get("common") if isinstance(pay.get("common"), Mapping) else {}
        saa = saa_by_obs.get(oid, {})
        lm = lead_menu_by_obs.get(oid, {})

        scanner = str(
            saa.get("scanner")
            or lm.get("scanner")
            or common.get("scanner")
            or pay.get("tool_id")
            or pay.get("tool")
            or pay.get("capability")
            or ""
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
            or rule_id
        ).strip()
        # Strip leading rule_id echo from ob.text when duplicated
        if msg.startswith(rule_id + " "):
            msg = msg[len(rule_id) + 1 :].strip()

        if is_noise_scanner_rule(scanner, rule_id, category=cat_raw, message=msg):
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
        elif "[" in msg and "](" in msg:
            clean_msg = re.sub(r"\[([^\]]+)\]\(\d+\)", r"\1", msg)
            msg = clean_msg

        symbol = str(pay.get("procedure") or "").strip() or _lookup_enclosing_symbol(symbol_spans, path, sline)
        tool_lbl = canonical_tool_name(scanner)

        is_sca = (
            cat_raw in {"dependency_advisory", "vulnerability_matching"}
            or scanner in {"native-advisory-lookup", "tool-cve-bin-tool", "cve-bin-tool", "grype", "tool-grype"}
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
            sca_msg = rich_desc if (rich_desc and "a lead, not a confirmed" in msg) else msg
            if is_high_crit:
                sca_obs_by_cve[cve_id].append(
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

    # 4. Assemble unified FindingRows with live 3-state status resolution
    finding_rows: list[dict[str, Any]] = []
    all_tools_present: set[str] = set()
    all_components_present: set[str] = set()
    all_categories_present: set[str] = set()
    all_asvs_sections: set[str] = set()
    asvs_mapped = 0
    asvs_no_link = 0
    asvs_no_cwe = 0

    def _resolve_row_status(
        obs_ids: Sequence[str],
        *,
        is_sca: bool = False,
        reachability: str | None = None,
    ) -> dict[str, Any]:
        # Resolve observation statuses, propagating canonical_observation_id when deduplicated in ISR
        statuses = []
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
                "poc_status": win.poc_status,
                "rationale": win.rationale,
            }

        target_count = max(1, admitted_expected) if saa_by_obs else len(obs_ids)
        if statuses and len(statuses) >= target_count and all(st.status == STATUS_NOT_AN_ISSUE for st in statuses):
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
                "poc_status": win.poc_status,
                "rationale": win.rationale,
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
                "poc_status": None,
                "rationale": "Vulnerable symbol call chain verified reachable from first-party target code.",
            }

        non_refuted = [st for st in statuses if st.status != STATUS_NOT_AN_ISSUE]
        win = non_refuted[0] if non_refuted else (statuses[0] if statuses else None)
        pending_stage = (
            win.stage
            if (win is not None and win.status != STATUS_NOT_AN_ISSUE)
            else ("queued_for_isr" if downstream.isr_attempt is None else "in_review_queue")
        )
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
            "poc_status": win.poc_status if win else None,
            "rationale": win.rationale if win else None,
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

        live_info = _resolve_row_status(obs_ids)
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
    if row.get("package_ids"):
        live_bits.append("Lead package: " + ", ".join(f"<code>{esc(p)}</code>" for p in row["package_ids"][:2]))
    if row.get("claim_ids"):
        live_bits.append("Claim: " + ", ".join(f"<code>{esc(c)}</code>" for c in row["claim_ids"][:2]))
    if row.get("finding_ids"):
        live_bits.append("Finding: " + ", ".join(f"<code>{esc(f)}</code>" for f in row["finding_ids"][:2]))

    rat_html = f"<br><strong>Review rationale:</strong> {esc(row['rationale'])}" if row.get("rationale") else ""

    return (
        "<details><summary>Record</summary>"
        f"<p><strong>Source lane:</strong> {esc(row['source_label'])} &middot; "
        f"<strong>Merged alerts:</strong> <b>{int(row['raw_alert_count'])}</b><br>"
        f"<strong>Rule IDs:</strong> {rules_html}{taint_line}{cs_line}</p>"
        f"<p>{'<br>'.join(live_bits)}{rat_html}</p>"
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

        tr_lines.append(
            f'<tr id="sast-{fid}" data-status="{esc(row["status"])}" '
            f'data-severity="{esc(row["severity"])}" data-tools="{esc(tools_attr)}" '
            f'data-component="{esc(row["component"])}" data-category="{esc(row["vuln_class"])}" '
            f'data-asvs="{esc(row["asvs_data"])}">'
            f'<td class="num"><a href="#sast-{fid}">{fid}</a></td>'
            f"<td>{render_status_pill(str(row['status']))}</td>"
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
        f'<p class="note"><strong>Progressive SAST &amp; SCA verification tracker.</strong> Observed at {esc(observed_at)} '
        f"(stage: <code>{esc(stage)}</code>). Each deduplicated lead updates live across ISR lead triage, Red/Blue/Verifier/Judge "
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
        "exception/<code>operator[]</code> rules); and excludes Low/Medium/Info alerts not triaged as High or Critical.</p>",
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
