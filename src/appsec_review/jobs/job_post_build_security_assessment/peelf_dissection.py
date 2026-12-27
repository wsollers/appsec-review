"""Bounded ``peelf_viewer`` binary dissection harvester for ``job_post_build_security_assessment``.

Runs ``appsec-review/tool-exe-viewer:1.1.0`` offline in ``--headless`` mode without executing the
target binary, harvesting:
- ``--clr`` (.NET ECMA-335 metadata and P/Invoke native import bindings)
- ``--rtti`` (recovered MSVC / Itanium C++ classes and virtual method tables)
- ``--trace-to`` (shortest entry-to-sink call chains with dominating branch guards)
- ``--dissect`` (``peelf_dissection/1`` per-function stack frame size, stack canary, local buffer
  sizes, and CFG guard summaries)
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping, MutableMapping, Sequence
import copy
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import threading
from types import MappingProxyType
from typing import Any

from appsec_review.applicability import resolved_configuration_identity
from appsec_review.container_runtime.catalog import ContainerCatalog, load_catalog
from appsec_review.container_runtime.executor import (
    ContainerExecutor,
    ExecutionRequest,
    ImageUnavailableError,
)
from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.storage import canonical_json

TOOL_ID = "tool-exe-viewer"
PEELF_DISSECTION_SCHEMA = "peelf_dissection/1"
PEELF_TRACE_SCHEMA = "peelf_trace/1"
ExecutorFactory = Callable[[ContainerCatalog, Path], ContainerExecutor]

DANGEROUS_SINK_IMPORTS: tuple[str, ...] = (
    "popen",
    "system",
    "execve",
    "execl",
    "execlp",
    "execvp",
    "ShellExecuteA",
    "ShellExecuteW",
    "CreateProcessA",
    "CreateProcessW",
    "memcpy",
    "memmove",
    "strcpy",
    "strncpy",
    "strcat",
    "strncat",
    "sprintf",
    "vsprintf",
    "snprintf",
    "vsnprintf",
    "sscanf",
    "fscanf",
    "printf",
    "fprintf",
    "vprintf",
    "vfprintf",
    "syslog",
    "gets",
    "recvfrom",
    "recv",
    "recvmsg",
    "WSARecvFrom",
    "WSARecv",
    "SSL_CTX_set_cipher_list",
    "EVP_MD5",
    "ShellExecuteExA",
    "ShellExecuteExW",
    "CreateProcessAsUserA",
    "CreateProcessAsUserW",
    "CreateProcessWithLogonW",
    "CreateProcessWithTokenW",
    "WinExec",
)

_SKIP_BOILERPLATE_SYMBOLS = frozenset({
    "_init",
    "_fini",
    "_start",
    "__libc_start_main",
    "__libc_csu_init",
    "__libc_csu_fini",
    "__libc_single_threaded",
    "__gmon_start__",
    "__cxa_finalize",
    "__cxa_atexit",
    "__gxx_personality_v0",
    "__gxx_personality_seh0",
    "_Unwind_Resume",
    "_Unwind_Backtrace",
    "_Unwind_RaiseException",
    "__clang_call_terminate",
    "deregister_tm_clones",
    "register_tm_clones",
    "__do_global_dtors_aux",
    "frame_dummy",
    "_DYNAMIC",
    "_GLOBAL_OFFSET_TABLE_",
    "_IO_stdin_used",
    "_edata",
    "_end",
    "__bss_start",
    "__data_start",
    "data_start",
    "__dso_handle",
    "__TMC_END__",
    "__FRAME_END__",
    "__GNU_EH_FRAME_HDR",
    "__abi_tag",
    "__do_global_dtors_aux_fini_array_entry",
    "__frame_dummy_init_array_entry",
    "rust_begin_unwind",
    "rust_eh_personality",
    "rust_oom",
})

_NON_CODE_BOILERPLATE_PREFIXES: tuple[str, ...] = (
    "DW.ref.",
    "GCC_except_table",
    ".L",
    "_ZGV",
    "_ZTI",
    "_ZTS",
    "_ZTV",
    "_ZTT",
)

_BOILERPLATE_OR_STL_MANGLED_PREFIXES: tuple[str, ...] = (
    *_NON_CODE_BOILERPLATE_PREFIXES,
    "_ITM_",
    "_GLOBAL__sub_I_",
    "_GLOBAL__D_",
    "__cxa_",
    "__gxx_personality_",
    "_Unwind_",
    "__rust_",
    "sub_0x0",
    "_ZNSt",
    "_ZNKSt",
    "_ZSt",
    "_ZN9__gnu_cxx",
    "_ZNK9__gnu_cxx",
    "_ZNSi",
    "_ZNKSi",
    "_ZNSo",
    "_ZNKSo",
    "_ZNSd",
    "_ZNKSd",
    "_ZNSs",
    "_ZNKSs",
    "_ZNSa",
    "_ZNKSa",
    "_ZN3std",
    "_ZN4core9panicking",
    "_ZN4core3fmt",
    "_ZN4core3ptr",
    "_ZN4core5slice",
    "_ZN4core3str",
    "_ZN4core6option",
    "_ZN4core6result",
    "_ZN5alloc",
    "_ZN17compiler_builtins",
    "_ZN9panic_unwind",
    "_RNvCs",
    "_RNvNtCs",
)

_STL_THUNK_RE = re.compile(r"^_ZT(?:hn|v0_n)[0-9]+_(?:NSt|NKSt|N9__gnu_cxx|NK9__gnu_cxx)")
_COMPLETED_STATIC_RE = re.compile(r"^completed\.[0-9]+$")
_CXX_CTOR_DTOR_MANGLED_RE = re.compile(r"(?:C[123]|D[012])E")
_SECURITY_SYMBOL_RE = re.compile(
    r"(?i)(?:handle|on_[a-z0-9]|parse|unpack|pack|decode|encode|decrypt|encrypt|"
    r"verify|validate|auth|login|token|ticket|session|jwt|hmac|sha256|sha1|md5|sign|crypt|cipher|tls|ssl|"
    r"packet|frame|datagram|message|msg|payload|proto|stream|socket|recv|send|connect|listen|accept|"
    r"request|response|route|dispatch|endpoint|webhook|http|url|uri|header|cookie|body|json|xml|yaml|"
    r"cmd|command|exec|spawn|shell|query|sql|script|eval|"
    r"file|path|archive|zip|tar|upload|download|read|write|save|load|storage|store|crash|minidump|scrub|"
    r"copy|buf|alloc|checkout|receipt|order|policy)"
)

# A 169 MB symbol file produced a 105 MiB audit; the published summary stays bounded.
_MAX_JSON_OUTPUT_BYTES = 128 * 1024 * 1024
# The catalog's uniform scanner limit is too small for a binary of a few hundred MB: the viewer's
# memory use follows the size of the binary and its symbols, not the number of queries in a pass.
_VIEWER_MEMORY = "4g"
_MAX_DISSECT_FUNCTIONS = 16
_MAX_TRACE_SINKS = 8
_MAX_LOCALS_PER_FUNCTION = 10
_MAX_GUARDS_PER_FUNCTION = 10
_MAX_PATHS_PER_SINK = 3
_MAX_HOPS_PER_PATH = 8
_MAX_PINVOKE_ENTRIES = 24
_MAX_RTTI_CLASSES = 16
_MAX_RTTI_VTABLES = 16
_MAX_INDEXED_DISSECT_FUNCTIONS = 64
_MAX_INDEXED_GUARDS_PER_FUNCTION = 8
_MAX_INDEXED_SINK_TRACES_PER_FUNCTION = 4
_MAX_PSEUDO_C_CHARS = 4096
_DENIED_PAYLOAD_KEY_RE = re.compile(
    r"(?i)^(path|argv|command(?:_line|_text)?|credentials?|environment|model(?:_output|_text)?|"
    r"raw_artifacts?|source_text|stderr|stdout|protected(?:_artifacts?|_data)?)$"
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_LOC_LINE_SUFFIX_RE = re.compile(r"^(.+):([0-9]+)(?:-([0-9]+))?$")


def _clean_source_loc(source_file: Any, line_start: Any = None, line_end: Any = None) -> str | None:
    raw = str(source_file or "").strip().replace("\\", "/")
    if not raw:
        return None
    if raw.startswith("/workspace/"):
        raw = raw[len("/workspace/"):]
    while raw.startswith("./"):
        raw = raw[2:]
    if raw.startswith(("/home/", "/Users/", "/tmp/", "/var/")):
        raw = f"<external-path>/{PurePosixPath(raw).name}"
    start = int(line_start) if isinstance(line_start, int) and not isinstance(line_start, bool) and line_start > 0 else 0
    end = int(line_end) if isinstance(line_end, int) and not isinstance(line_end, bool) and line_end > 0 else start
    if start > 0:
        return f"{raw}:{start}-{end}" if end > start else f"{raw}:{start}"
    return raw[:512]


def _strip_sym_suffix(name: str) -> str:
    cleaned = name.strip()
    if not cleaned:
        return ""
    if not cleaned.startswith("?") and "@" in cleaned:
        cleaned = cleaned.split("@", 1)[0]
    if cleaned.endswith("@plt"):
        cleaned = cleaned[:-4]
    return cleaned.strip()


def _is_itanium_nested_data_symbol(base: str) -> bool:
    """Return True when ``base`` is an Itanium ``_ZN...E`` data symbol with no function signature."""
    if not base.startswith("_ZN") or not base.endswith("E"):
        return False
    idx = 3
    end = len(base) - 1
    if idx >= end:
        return False
    seg_count = 0
    while idx < end:
        num_start = idx
        while idx < end and base[idx].isdigit():
            idx += 1
        if idx == num_start:
            return False
        seg_len = int(base[num_start:idx])
        if seg_len <= 0 or idx + seg_len > end:
            return False
        idx += seg_len
        seg_count += 1
    return idx == end and seg_count >= 1


def _extract_demangled_qualified_name(base: str) -> str:
    """Extract the qualified function/method name before top-level parameters in a demangled C++ symbol."""
    normalized = base.replace("(anonymous namespace)", "_anon_ns_").strip()
    if not normalized:
        return ""
    angle = 0
    stop_idx = len(normalized)
    idx = 0
    n_len = len(normalized)
    while idx < n_len:
        ch = normalized[idx]
        if ch == "<":
            prev = normalized[:idx].rstrip()
            if prev.endswith("operator") or prev.endswith("operator<"):
                idx += 1
                continue
            angle += 1
        elif ch == ">" and angle > 0:
            prev = normalized[:idx].rstrip()
            if not prev.endswith("operator") and not prev.endswith("operator-"):
                angle -= 1
        elif ch == "(" and angle == 0:
            prev = normalized[:idx].rstrip()
            if prev.endswith(("decltype", "noexcept", "__attribute__")):
                depth = 1
                idx += 1
                while idx < n_len and depth > 0:
                    if normalized[idx] == "(":
                        depth += 1
                    elif normalized[idx] == ")":
                        depth -= 1
                    idx += 1
                continue
            stop_idx = idx
            break
        idx += 1

    head = normalized[:stop_idx].strip()
    if not head:
        return ""

    tokens: list[str] = []
    angle = 0
    tok_start = 0
    for pos, ch in enumerate(head):
        if ch == "<":
            prev = head[:pos].rstrip()
            if not (prev.endswith("operator") or prev.endswith("operator<")):
                angle += 1
        elif ch == ">" and angle > 0:
            prev = head[:pos].rstrip()
            if not (prev.endswith("operator") or prev.endswith("operator-")):
                angle -= 1
        elif ch.isspace() and angle == 0:
            if pos > tok_start:
                tokens.append(head[tok_start:pos])
            tok_start = pos + 1
    if tok_start < len(head):
        tokens.append(head[tok_start:])

    if not tokens:
        return ""
    for tok in tokens:
        cleaned_tok = tok.lstrip("*&")
        if cleaned_tok.endswith("::operator") or cleaned_tok.startswith(("std::operator", "__gnu_cxx::operator")):
            return cleaned_tok
    return tokens[-1].lstrip("*&")


def is_boilerplate_or_stl_symbol(symbol: Any) -> bool:
    """Return True when ``symbol`` is C/C++/Rust/CRT boilerplate or C++ standard library machinery."""
    raw = str(symbol or "").strip()
    if not raw:
        return False
    base = _strip_sym_suffix(raw)
    if not base:
        return False
    if base in _SKIP_BOILERPLATE_SYMBOLS:
        return True
    if base.startswith(_BOILERPLATE_OR_STL_MANGLED_PREFIXES):
        return True
    if _COMPLETED_STATIC_RE.match(base) or _STL_THUNK_RE.match(base):
        return True
    if _is_itanium_nested_data_symbol(base):
        return True
    if "::" in base:
        qname = _extract_demangled_qualified_name(base)
        if qname.startswith(("std::", "__gnu_cxx::")):
            return True
    return False


def is_system_header_location(location: Any) -> bool:
    """Return True when ``location`` points into a system or compiler toolchain header directory."""
    if not isinstance(location, str):
        return False
    slashed = location.strip().replace("\\", "/")
    if not slashed:
        return False
    match = _LOC_LINE_SUFFIX_RE.match(slashed)
    path_part = match.group(1).strip() if match else slashed
    if not path_part:
        return False
    if path_part.startswith(("/usr/include/", "/usr/lib/", "/lib/gcc/", "/lib64/gcc/")):
        return True
    if "/include/c++/" in path_part or "/lib/gcc/" in path_part:
        return True
    if path_part.startswith("/"):
        normed = posixpath.normpath(path_part)
        if normed.startswith(("/usr/include/", "/usr/lib/", "/lib/gcc/", "/lib64/gcc/", "/include/c++/")):
            return True
        if "/include/c++/" in normed or "/lib/gcc/" in normed:
            return True
    return False


def _is_non_code_symbol(symbol: str) -> bool:
    base = _strip_sym_suffix(symbol)
    if not base:
        return True
    if base.startswith(_NON_CODE_BOILERPLATE_PREFIXES):
        return True
    if base in {
        "_DYNAMIC",
        "_GLOBAL_OFFSET_TABLE_",
        "_IO_stdin_used",
        "_edata",
        "_end",
        "__bss_start",
        "__data_start",
        "data_start",
        "__dso_handle",
        "__TMC_END__",
        "__FRAME_END__",
        "__GNU_EH_FRAME_HDR",
        "__abi_tag",
        "__do_global_dtors_aux_fini_array_entry",
        "__frame_dummy_init_array_entry",
    }:
        return True
    return _COMPLETED_STATIC_RE.match(base) is not None or _is_itanium_nested_data_symbol(base)


def _compact_guard(guard: Mapping[str, Any]) -> dict[str, Any]:
    comparison = str(guard.get("comparison") or "")[:160]
    branch = str(guard.get("branch") or "")[:64]
    out: dict[str, Any] = {
        "address": str(guard.get("address") or "")[:32],
        "comparison": comparison,
        "branch": branch,
    }
    arm = str(guard.get("arm_toward_call") or "").strip()
    if arm:
        out["arm_toward_call"] = arm[:32]
    loc = _clean_source_loc(guard.get("source_file"), guard.get("source_line"))
    if not loc and isinstance(guard.get("source_location"), str) and guard["source_location"].strip():
        raw_loc = guard["source_location"].strip()
        match = _LOC_LINE_SUFFIX_RE.match(raw_loc)
        if match:
            l_start = int(match.group(2))
            l_end = int(match.group(3)) if match.group(3) else None
            loc = _clean_source_loc(match.group(1), l_start, l_end)
        else:
            loc = _clean_source_loc(raw_loc, guard.get("source_line"))
    if loc:
        out["source_location"] = loc
    raw_instr = str(guard.get("instruction") or "").strip()
    if raw_instr:
        out["instruction"] = raw_instr[:230]
    elif comparison or branch:
        out["instruction"] = "; ".join(part for part in (comparison, branch) if part)[:230]
    return out


def _guard_priority_rank(guard: Mapping[str, Any]) -> int:
    loc = str(guard.get("source_location") or guard.get("source_file") or "").strip()
    if loc and not is_system_header_location(loc):
        return 0
    if not loc:
        return 1
    return 2


def _collect_import_bases(entries: Any, available_by_base: dict[str, str]) -> None:
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
        return
    for entry in entries:
        if isinstance(entry, str):
            base = _strip_sym_suffix(entry)
            if base:
                available_by_base.setdefault(base, base)
        elif isinstance(entry, Mapping):
            for key in ("name", "symbol", "demangled_name", "function"):
                val = str(entry.get(key) or "").strip()
                base = _strip_sym_suffix(val)
                if base:
                    available_by_base.setdefault(base, base)
            nested = entry.get("functions") or entry.get("symbols") or entry.get("imports")
            if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes)):
                for sub in nested:
                    if isinstance(sub, str):
                        base = _strip_sym_suffix(sub)
                        if base:
                            available_by_base.setdefault(base, base)
                    elif isinstance(sub, Mapping):
                        val = str(sub.get("name") or sub.get("symbol") or "").strip()
                        base = _strip_sym_suffix(val)
                        if base:
                            available_by_base.setdefault(base, base)


def select_dangerous_imports(
    audit_doc: Mapping[str, Any],
    *,
    record: Mapping[str, Any] | None = None,
    max_sinks: int = _MAX_TRACE_SINKS,
) -> list[str]:
    """Return dangerous sink imports present in ``audit_doc`` or ``record`` in priority order."""
    available_by_base: dict[str, str] = {}

    if isinstance(audit_doc, Mapping):
        _collect_import_bases(audit_doc.get("imports"), available_by_base)
        raw_symbols = audit_doc.get("symbols")
        if isinstance(raw_symbols, Sequence) and not isinstance(raw_symbols, (str, bytes)):
            for sym in raw_symbols:
                if not isinstance(sym, Mapping):
                    continue
                if sym.get("dynamic") is True and int(sym.get("virtual_address") or 0) == 0:
                    val = str(sym.get("name") or sym.get("demangled_name") or "").strip()
                    base = _strip_sym_suffix(val)
                    if base:
                        available_by_base.setdefault(base, base)

    if isinstance(record, Mapping):
        _collect_import_bases(record.get("imports"), available_by_base)

    selected: list[str] = []
    seen_selected: set[str] = set()
    for sink in DANGEROUS_SINK_IMPORTS:
        chosen_sym: str | None = None
        for variant in (sink, f"__{sink}_chk", f"__isoc99_{sink}", f"__isoc23_{sink}"):
            if variant in available_by_base:
                chosen_sym = available_by_base[variant]
                break
        if chosen_sym and chosen_sym not in seen_selected:
            seen_selected.add(chosen_sym)
            selected.append(chosen_sym)
            if len(selected) >= max_sinks:
                break
    return selected


def _decode_itanium_qualified_name(sym: str) -> str:
    """Best-effort extract ``ns::func`` from an Itanium mangled ``_Z...`` function symbol."""
    base = _strip_sym_suffix(sym)
    if not base.startswith("_Z"):
        return ""
    idx = 2
    nested = False
    if idx < len(base) and base[idx] == "N":
        nested = True
        idx += 1
        while idx < len(base) and base[idx] in "KVrRO":
            idx += 1
    parts: list[str] = []
    while idx < len(base):
        if nested and base[idx] == "E":
            break
        if base[idx] == "I":
            depth = 1
            idx += 1
            while idx < len(base) and depth > 0:
                if base[idx] == "I":
                    depth += 1
                elif base[idx] == "E":
                    depth -= 1
                idx += 1
            continue
        if base[idx] == "B":
            idx += 1
            n_start = idx
            while idx < len(base) and base[idx].isdigit():
                idx += 1
            if idx == n_start:
                break
            idx += int(base[n_start:idx])
            continue
        if not base[idx].isdigit():
            break
        n_start = idx
        while idx < len(base) and base[idx].isdigit():
            idx += 1
        seg_len = int(base[n_start:idx])
        if seg_len <= 0 or idx + seg_len > len(base):
            break
        seg = base[idx : idx + seg_len]
        idx += seg_len
        parts.append("_anon_ns_" if seg == "_GLOBAL__N_1" else seg)
        if not nested:
            break
    return "::".join(parts)


def _canonical_demangled_qname(sym: str) -> str:
    base = _strip_sym_suffix(sym)
    if base.startswith("_Z"):
        return ""
    qname = _extract_demangled_qualified_name(base)
    if "[" in qname:
        qname = re.sub(r"\[abi:[^\]]+\]", "", qname)
    if "<" in qname:
        qname = qname.split("<", 1)[0]
    return qname.strip()


def _tier2_symbol_rank(name: str, demangled: str = "") -> tuple[int, int]:
    base = _strip_sym_suffix(name)
    combined = f"{base} {demangled}".strip()
    is_anon = 1 if ("_GLOBAL__N_1" in combined or "(anonymous namespace)" in combined) else 0
    is_ctor_dtor = (
        "::~" in combined
        or base.startswith("_ZZ")
        or (base.startswith("_Z") and _CXX_CTOR_DTOR_MANGLED_RE.search(base) is not None)
    )
    if is_ctor_dtor:
        return (2, is_anon)
    if base == "main" or _SECURITY_SYMBOL_RE.search(combined) is not None:
        return (0, is_anon)
    return (1, is_anon)


def select_dissection_functions(
    audit_doc: Mapping[str, Any],
    trace_doc: Mapping[str, Any] | None = None,
    *,
    record: Mapping[str, Any] | None = None,
    max_functions: int = _MAX_DISSECT_FUNCTIONS,
) -> list[str]:
    """Select first-party sink-calling and security-relevant functions, excluding STL/CRT boilerplate."""
    if max_functions <= 0:
        return []

    imported_bases: dict[str, str] = {}
    if isinstance(audit_doc, Mapping):
        _collect_import_bases(audit_doc.get("imports"), imported_bases)
    if isinstance(record, Mapping):
        _collect_import_bases(record.get("imports"), imported_bases)

    alias_map: dict[str, set[str]] = {}
    if isinstance(audit_doc, Mapping):
        raw_audit_syms = audit_doc.get("symbols")
        if isinstance(raw_audit_syms, Sequence) and not isinstance(raw_audit_syms, (str, bytes)):
            for sym in raw_audit_syms:
                if not isinstance(sym, Mapping):
                    continue
                s_name = str(sym.get("name") or "").strip()
                s_dem = str(sym.get("demangled_name") or "").strip()
                if s_name and s_dem and s_name != s_dem:
                    alias_map.setdefault(s_name, set()).add(s_dem)
                    alias_map.setdefault(s_dem, set()).add(s_name)

    chosen: list[str] = []
    seen: set[str] = set()
    seen_demangled_qnames: set[str] = set()
    fallback_boilerplate: list[str] = []
    seen_fallback: set[str] = set()

    def _mark_seen(sym: str) -> None:
        seen.add(sym)
        base = _strip_sym_suffix(sym)
        if base:
            seen.add(base)
        dem_q = _canonical_demangled_qname(sym)
        if dem_q and ("(" in sym or "::" in sym):
            seen_demangled_qnames.add(dem_q)
        for alias in alias_map.get(sym, ()):
            seen.add(alias)
            alias_q = _canonical_demangled_qname(alias)
            if alias_q:
                seen_demangled_qnames.add(alias_q)

    def _add_first_party(sym: str, demangled: str = "") -> None:
        cleaned = str(sym or "").strip()
        if not cleaned or cleaned in seen or _strip_sym_suffix(cleaned) in seen:
            return
        if cleaned.startswith("_Z"):
            decoded_q = _decode_itanium_qualified_name(cleaned)
            if decoded_q and decoded_q in seen_demangled_qnames:
                return
        if is_boilerplate_or_stl_symbol(cleaned) or (demangled and is_boilerplate_or_stl_symbol(demangled)):
            if not _is_non_code_symbol(cleaned) and cleaned not in seen_fallback:
                seen_fallback.add(cleaned)
                fallback_boilerplate.append(cleaned)
            return
        _mark_seen(cleaned)
        if demangled:
            seen.add(demangled)
            dem_q = _canonical_demangled_qname(demangled)
            if dem_q:
                seen_demangled_qnames.add(dem_q)
        chosen.append(cleaned)

    def _add_fallback_if_code(sym: str) -> None:
        cleaned = str(sym or "").strip()
        if not cleaned or _is_non_code_symbol(cleaned) or cleaned in seen_fallback:
            return
        base = _strip_sym_suffix(cleaned)
        if not base or base in imported_bases:
            return
        seen_fallback.add(cleaned)
        fallback_boilerplate.append(cleaned)

    trace_sources: list[Any] = []
    if isinstance(trace_doc, Mapping):
        trace_sources.append(trace_doc.get("traces"))
        trace_sources.append(trace_doc.get("entry_to_sink_traces"))
    if isinstance(record, Mapping):
        rec_traces = record.get("entry_to_sink_traces")
        if isinstance(rec_traces, Mapping):
            trace_sources.append(rec_traces.get("traces"))
        elif isinstance(rec_traces, Sequence) and not isinstance(rec_traces, (str, bytes)):
            trace_sources.append(rec_traces)

    direct_trace_callers: list[str] = []
    upstream_trace_callers: list[str] = []
    for raw_traces in trace_sources:
        if not isinstance(raw_traces, Sequence) or isinstance(raw_traces, (str, bytes)):
            continue
        for trace in raw_traces:
            if not isinstance(trace, Mapping):
                continue
            paths = trace.get("paths")
            path_items: Sequence[Mapping[str, Any]] = (
                [p for p in paths if isinstance(p, Mapping)]
                if isinstance(paths, Sequence) and not isinstance(paths, (str, bytes)) and paths
                else [trace]
            )
            for path in path_items:
                hops = [h for h in (path.get("hops") or ()) if isinstance(h, Mapping)]
                if hops:
                    found_direct = False
                    for hop in reversed(hops):
                        caller = str(hop.get("caller") or hop.get("function") or "").strip()
                        if not caller:
                            continue
                        if is_boilerplate_or_stl_symbol(caller):
                            _add_fallback_if_code(caller)
                            continue
                        if not found_direct:
                            direct_trace_callers.append(caller)
                            found_direct = True
                        else:
                            upstream_trace_callers.append(caller)
                    entry_sym = str(path.get("entry_symbol") or path.get("entry") or "").strip()
                    if entry_sym:
                        if is_boilerplate_or_stl_symbol(entry_sym):
                            _add_fallback_if_code(entry_sym)
                        else:
                            upstream_trace_callers.append(entry_sym)
                else:
                    flat_caller = str(path.get("caller") or path.get("function") or "").strip()
                    if flat_caller:
                        if is_boilerplate_or_stl_symbol(flat_caller):
                            _add_fallback_if_code(flat_caller)
                        else:
                            direct_trace_callers.append(flat_caller)
                    entry_sym = str(path.get("entry_symbol") or path.get("entry") or "").strip()
                    if entry_sym:
                        if is_boilerplate_or_stl_symbol(entry_sym):
                            _add_fallback_if_code(entry_sym)
                        else:
                            upstream_trace_callers.append(entry_sym)

    for caller in direct_trace_callers:
        if len(chosen) >= max_functions:
            return chosen[:max_functions]
        _add_first_party(caller)
    for caller in upstream_trace_callers:
        if len(chosen) >= max_functions:
            return chosen[:max_functions]
        _add_first_party(caller)

    defined_candidates: list[tuple[tuple[int, int], int, int, str, str]] = []
    cand_order = 0

    if isinstance(audit_doc, Mapping):
        raw_symbols = audit_doc.get("symbols")
        if isinstance(raw_symbols, Sequence) and not isinstance(raw_symbols, (str, bytes)):
            for sym in raw_symbols:
                if not isinstance(sym, Mapping):
                    continue
                va = _safe_int(sym.get("virtual_address"), 0)
                size = _safe_int(sym.get("size"), 0)
                sym_type = sym.get("type")
                is_func = sym_type == 2 or str(sym_type).lower() in {"func", "function"}
                if va <= 0 or (size <= 0 and not is_func):
                    continue
                if sym.get("dynamic") is True and size <= 0:
                    continue
                name = str(sym.get("name") or sym.get("demangled_name") or "").strip()
                demangled = str(sym.get("demangled_name") or "").strip()
                base = _strip_sym_suffix(name)
                if not base:
                    continue
                if base.startswith("__") or is_boilerplate_or_stl_symbol(name) or (
                    demangled and is_boilerplate_or_stl_symbol(demangled)
                ):
                    _add_fallback_if_code(name)
                    continue
                cand_order += 1
                defined_candidates.append((_tier2_symbol_rank(name, demangled), -size, cand_order, name, demangled))

    if isinstance(record, Mapping):
        raw_exports = record.get("exports")
        if isinstance(raw_exports, Sequence) and not isinstance(raw_exports, (str, bytes)):
            for exp in raw_exports:
                exp_name = (
                    str(exp.get("name") or exp.get("symbol") or "").strip()
                    if isinstance(exp, Mapping)
                    else str(exp or "").strip()
                )
                base = _strip_sym_suffix(exp_name)
                if not base:
                    continue
                if base.startswith("__") or is_boilerplate_or_stl_symbol(exp_name):
                    _add_fallback_if_code(exp_name)
                    continue
                cand_order += 1
                defined_candidates.append((_tier2_symbol_rank(exp_name), 0, cand_order, exp_name, ""))

        rec_symbols = record.get("symbols")
        raw_defined: Sequence[Any] = ()
        if isinstance(rec_symbols, Mapping):
            dn = rec_symbols.get("defined_names")
            if isinstance(dn, Sequence) and not isinstance(dn, (str, bytes)):
                raw_defined = dn
        elif isinstance(rec_symbols, Sequence) and not isinstance(rec_symbols, (str, bytes)):
            raw_defined = rec_symbols

        for sym_entry in raw_defined:
            sym_name = (
                str(sym_entry.get("name") or sym_entry.get("symbol") or "").strip()
                if isinstance(sym_entry, Mapping)
                else str(sym_entry or "").strip()
            )
            base = _strip_sym_suffix(sym_name)
            if not base or base in imported_bases:
                continue
            if base.startswith("__") or is_boilerplate_or_stl_symbol(sym_name):
                _add_fallback_if_code(sym_name)
                continue
            cand_order += 1
            defined_candidates.append((_tier2_symbol_rank(sym_name), 0, cand_order, sym_name, ""))

    defined_candidates.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    for _prio, _neg_sz, _ord, name, demangled in defined_candidates:
        if len(chosen) >= max_functions:
            break
        _add_first_party(name, demangled)

    if not chosen and fallback_boilerplate:
        return fallback_boilerplate[:max_functions]

    return chosen[:max_functions]

def summarize_peelf_dissection_bundle(
    audit_doc: Mapping[str, Any],
    *,
    dissect_doc: Mapping[str, Any] | None = None,
    trace_doc: Mapping[str, Any] | None = None,
    tool_version: str = "1.1.0",
) -> dict[str, Any]:
    """Construct a bounded, deterministic ``peelf_binary_dissection`` summary record."""
    binary_meta = audit_doc.get("binary") if isinstance(audit_doc.get("binary"), Mapping) else {}
    target_profile = audit_doc.get("target_profile") if isinstance(audit_doc.get("target_profile"), Mapping) else {}
    arch = str(
        (dissect_doc or {}).get("architecture")
        or (trace_doc or {}).get("architecture")
        or binary_meta.get("architecture")
        or binary_meta.get("arch")
        or audit_doc.get("architecture")
        or target_profile.get("architecture")
        or "unknown"
    )[:64]

    dominating_by_caller: dict[str, list[dict[str, Any]]] = {}
    sink_traces: list[dict[str, Any]] = []
    if isinstance(trace_doc, Mapping):
        for tr in (trace_doc.get("traces") or ())[:_MAX_TRACE_SINKS]:
            if not isinstance(tr, Mapping):
                continue
            sink_sym = str(tr.get("sink_symbol") or tr.get("sink_query") or "")[:128]
            compact_paths: list[dict[str, Any]] = []
            for path in (tr.get("paths") or ())[:_MAX_PATHS_PER_SINK]:
                if not isinstance(path, Mapping):
                    continue
                compact_hops: list[dict[str, Any]] = []
                for hop in (path.get("hops") or ())[:_MAX_HOPS_PER_PATH]:
                    if not isinstance(hop, Mapping):
                        continue
                    caller = str(hop.get("caller") or "")[:128]
                    callee = str(hop.get("callee") or "")[:128]
                    guards = [
                        _compact_guard(g)
                        for g in (hop.get("dominating_guards") or ())[:4]
                        if isinstance(g, Mapping)
                    ]
                    if caller and guards:
                        dominating_by_caller.setdefault(caller, []).extend(guards)
                    hop_entry: dict[str, Any] = {
                        "caller": caller,
                        "callee": callee,
                        "call_site_va": str(hop.get("call_site_va") or "")[:32],
                        "dominating_guards": guards,
                    }
                    loc = _clean_source_loc(hop.get("source_file"), hop.get("source_line"))
                    if loc:
                        hop_entry["source_location"] = loc
                    compact_hops.append(hop_entry)
                compact_paths.append({
                    "entry_symbol": str(path.get("entry_symbol") or "")[:128],
                    "hops": compact_hops,
                })
            if sink_sym:
                sink_traces.append({
                    "sink_symbol": sink_sym,
                    "direct_caller_count": int(tr.get("direct_caller_count") or 0),
                    "paths": compact_paths,
                })

    functions: list[dict[str, Any]] = []
    if isinstance(dissect_doc, Mapping):
        for fn in (dissect_doc.get("functions") or ())[:_MAX_DISSECT_FUNCTIONS]:
            if not isinstance(fn, Mapping):
                continue
            symbol = str(fn.get("demangled_symbol") or fn.get("symbol") or fn.get("query") or "")[:180]
            raw_sym = str(fn.get("symbol") or fn.get("raw_symbol") or symbol)[:180]
            posture = fn.get("posture") if isinstance(fn.get("posture"), Mapping) else {}
            cfg = fn.get("cfg_summary") if isinstance(fn.get("cfg_summary"), Mapping) else {}

            raw_locals = [
                loc for loc in (fn.get("locals") or ()) if isinstance(loc, Mapping)
            ]
            raw_locals.sort(
                key=lambda item: (
                    0 if item.get("is_buffer") else 1,
                    -int(item.get("byte_size") or 0),
                    str(item.get("name") or ""),
                )
            )
            locals_summary = [
                {
                    "name": str(loc.get("name") or "")[:96],
                    "type": str(loc.get("type") or "")[:96],
                    "byte_size": int(loc.get("byte_size") or 0),
                    "location_or_offset": str(loc.get("location_or_offset") or "")[:64],
                    "is_buffer": bool(loc.get("is_buffer")),
                    "source": str(loc.get("source") or "unknown")[:32],
                }
                for loc in raw_locals[:_MAX_LOCALS_PER_FUNCTION]
            ]

            raw_merged_guards: list[dict[str, Any]] = []
            seen_guards: set[tuple[str, str, str]] = set()
            for g in (
                *(dominating_by_caller.get(symbol, ())),
                *(dominating_by_caller.get(raw_sym, ())),
                *(cfg.get("guard_branches") or ()),
            ):
                if not isinstance(g, Mapping):
                    continue
                cg = _compact_guard(g) if ("comparison" in g or "branch" in g or "address" in g) else dict(g)
                gkey = (str(cg.get("address") or ""), str(cg.get("comparison") or ""), str(cg.get("branch") or ""))
                if gkey not in seen_guards:
                    seen_guards.add(gkey)
                    raw_merged_guards.append(cg)
                if len(raw_merged_guards) >= 128:
                    break
            raw_merged_guards.sort(key=_guard_priority_rank)
            merged_guards = raw_merged_guards[:_MAX_GUARDS_PER_FUNCTION]

            fn_entry: dict[str, Any] = {
                "symbol": symbol,
                "virtual_address": str(fn.get("virtual_address") or "")[:32],
                "size": int(fn.get("size") or 0),
                "stack_frame_bytes": int(posture.get("stack_frame_bytes") or 0),
                "has_stack_canary": bool(posture.get("has_stack_canary")),
                "has_indirect_branch_tracking": bool(posture.get("has_indirect_branch_tracking")),
                "dangerous_callees": [str(c)[:128] for c in (posture.get("dangerous_callees") or ())[:12]],
                "locals": locals_summary,
                "dominating_guards": merged_guards,
                "cfg_summary": {
                    "block_count": int(cfg.get("block_count") or 0),
                    "edge_count": int(cfg.get("edge_count") or 0),
                    "cyclomatic_complexity": int(cfg.get("cyclomatic_complexity") or 0),
                    "loop_header_count": len(cfg.get("loop_headers") or ()),
                },
            }
            src_loc = _clean_source_loc(
                fn.get("source_file"),
                fn.get("source_line_start"),
                fn.get("source_line_end"),
            )
            if (
                (not src_loc or is_system_header_location(src_loc))
                and not is_boilerplate_or_stl_symbol(symbol)
                and not is_boilerplate_or_stl_symbol(raw_sym)
            ):
                for mg in merged_guards:
                    mg_loc = str(mg.get("source_location") or "").strip()
                    if mg_loc and not is_system_header_location(mg_loc):
                        src_loc = mg_loc
                        break
            if src_loc:
                fn_entry["source_location"] = src_loc
            demangled_raw = str(fn.get("demangled_name") or "").strip()
            if demangled_raw:
                fn_entry["demangled_name"] = demangled_raw[:256]
            elif fn.get("demangled_symbol") and str(fn.get("demangled_symbol")).strip() != raw_sym:
                fn_entry["demangled_name"] = str(fn.get("demangled_symbol")).strip()[:256]
            raw_params = fn.get("parameters")
            if isinstance(raw_params, Sequence) and not isinstance(raw_params, (str, bytes)) and raw_params:
                fn_entry["parameters"] = [
                    _sanitize_dissection_value(param, depth=1) for param in raw_params[:16]
                ]
            raw_pseudo = fn.get("decompiled_pseudo_c") if fn.get("decompiled_pseudo_c") is not None else fn.get("pseudo_c")
            if isinstance(raw_pseudo, str) and raw_pseudo.strip():
                fn_entry["decompiled_pseudo_c"] = raw_pseudo[:_MAX_PSEUDO_C_CHARS]
            functions.append(fn_entry)

    raw_clr = audit_doc.get("clr") if isinstance(audit_doc.get("clr"), Mapping) else {}
    raw_pinvoke = (
        raw_clr.get("pinvoke_imports")
        if isinstance(raw_clr.get("pinvoke_imports"), Sequence)
        else raw_clr.get("pinvoke_entries")
        if isinstance(raw_clr.get("pinvoke_entries"), Sequence)
        else ()
    )
    pinvoke_entries = [
        {
            "method_name": str(item.get("method_name") or item.get("method_full_name") or "")[:180],
            "module_name": str(item.get("module_name") or "")[:128],
            "entry_point_name": str(item.get("entry_point_name") or "")[:128],
            "flags_summary": str(item.get("flags_summary") or "")[:128],
        }
        for item in raw_pinvoke[:_MAX_PINVOKE_ENTRIES]
        if isinstance(item, Mapping)
    ]
    clr_present = bool(
        raw_clr.get("present")
        or raw_clr.get("has_clr_header")
        or raw_clr.get("assembly")
        or pinvoke_entries
    )
    clr_summary: dict[str, Any] = {
        "present": clr_present,
        "assembly_ref_count": int(raw_clr.get("assembly_ref_count") or len(raw_clr.get("assembly_refs") or ())),
        "pinvoke_count": int(raw_clr.get("pinvoke_count") or len(raw_pinvoke)),
        "pinvoke_entries": pinvoke_entries,
    }

    raw_rtti = audit_doc.get("rtti") if isinstance(audit_doc.get("rtti"), Mapping) else {}
    raw_classes = raw_rtti.get("classes") if isinstance(raw_rtti.get("classes"), Sequence) else ()
    raw_orphans = raw_rtti.get("orphan_vtables") if isinstance(raw_rtti.get("orphan_vtables"), Sequence) else ()
    rtti_classes: list[dict[str, Any]] = []
    rtti_vtables: list[dict[str, Any]] = []

    for cls in raw_classes[:_MAX_RTTI_CLASSES]:
        if not isinstance(cls, Mapping):
            continue
        cls_name = str(cls.get("demangled_name") or cls.get("raw_type_name") or "")[:180]
        bases = [
            str(b.get("base_name") or b.get("raw_base_name") or "")[:128]
            for b in (cls.get("bases") or ())[:8]
            if isinstance(b, Mapping) and (b.get("base_name") or b.get("raw_base_name"))
        ]
        vtables = [vt for vt in (cls.get("vtables") or ()) if isinstance(vt, Mapping)]
        slot_total = sum(len(vt.get("slots") or ()) for vt in vtables)
        rtti_classes.append({
            "name": cls_name,
            "abi": str(cls.get("abi") or "")[:32],
            "inheritance": str(cls.get("inheritance") or "")[:48],
            "bases": bases,
            "vtable_count": len(vtables),
            "virtual_method_count": slot_total,
        })
        for vt in vtables:
            if len(rtti_vtables) >= _MAX_RTTI_VTABLES:
                break
            slots = [s for s in (vt.get("slots") or ()) if isinstance(s, Mapping)]
            methods = [
                str(s.get("resolved_symbol_name") or s.get("synthesized_name") or "")[:128]
                for s in slots[:8]
                if s.get("resolved_symbol_name") or s.get("synthesized_name")
            ]
            rtti_vtables.append({
                "owner": cls_name,
                "vtable_va": vt.get("vtable_va"),
                "slot_count": len(slots),
                "methods": methods,
            })

    for vt in raw_orphans:
        if len(rtti_vtables) >= _MAX_RTTI_VTABLES:
            break
        if not isinstance(vt, Mapping):
            continue
        slots = [s for s in (vt.get("slots") or ()) if isinstance(s, Mapping)]
        methods = [
            str(s.get("resolved_symbol_name") or s.get("synthesized_name") or "")[:128]
            for s in slots[:8]
            if s.get("resolved_symbol_name") or s.get("synthesized_name")
        ]
        rtti_vtables.append({
            "owner": "<orphan>",
            "vtable_va": vt.get("vtable_va"),
            "slot_count": len(slots),
            "methods": methods,
        })

    rtti_present = bool(raw_rtti.get("present") or rtti_classes or rtti_vtables)
    rtti_summary: dict[str, Any] = {
        "present": rtti_present,
        "class_count": int(raw_rtti.get("class_count") or len(raw_classes)),
        "orphan_vtable_count": int(raw_rtti.get("orphan_vtable_count") or len(raw_orphans)),
        "total_vtable_slots": int(raw_rtti.get("total_vtable_slots") or 0),
        "classes": rtti_classes,
        "vtables": rtti_vtables,
    }

    return {
        "schema": PEELF_DISSECTION_SCHEMA,
        "tool": f"{TOOL_ID}:{tool_version}",
        "architecture": arch,
        "functions": functions,
        "sink_traces": sink_traces,
        "clr": clr_summary,
        "rtti": rtti_summary,
    }


def _sanitize_dissection_value(value: Any, *, depth: int = 0) -> Any:
    if depth > 5:
        return None
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for raw_key, child in list(value.items())[:64]:
            key = str(raw_key)[:96]
            if not key or _DENIED_PAYLOAD_KEY_RE.fullmatch(key):
                continue
            sanitized_child = _sanitize_dissection_value(child, depth=depth + 1)
            if sanitized_child is not None or child is None:
                cleaned[key] = sanitized_child
        return cleaned
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        out_list: list[Any] = []
        for item in list(value)[:64]:
            sanitized_item = _sanitize_dissection_value(item, depth=depth + 1)
            if sanitized_item is not None:
                out_list.append(sanitized_item)
        return out_list
    if isinstance(value, str):
        return value[:_MAX_PSEUDO_C_CHARS]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:512]


def _norm_va(raw: Any) -> str:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return hex(raw).lower() if raw > 0 else ""
    text_val = str(raw or "").strip().lower()
    if not text_val:
        return ""
    if text_val.startswith("0x"):
        try:
            parsed = int(text_val, 16)
            return hex(parsed).lower() if parsed > 0 else ""
        except ValueError:
            return text_val[:32]
    if text_val.isdigit():
        parsed = int(text_val, 10)
        return hex(parsed).lower() if parsed > 0 else ""
    return text_val[:32]


def _format_va(raw: Any) -> str:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return hex(raw) if raw > 0 else ""
    return str(raw or "").strip()[:32]


def _safe_int(raw: Any, default: int = 0) -> int:
    if isinstance(raw, bool) or raw is None:
        return default
    if isinstance(raw, int):
        return raw
    try:
        text_val = str(raw).strip()
        return int(text_val, 16) if text_val.lower().startswith("0x") else int(text_val, 10)
    except (TypeError, ValueError):
        return default


def _normalize_known_paths(known_source_paths: Iterable[str]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in known_source_paths:
        if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
            continue
        slashed = raw.strip().replace("\\", "/")
        if slashed.startswith("/") or _WINDOWS_DRIVE_RE.match(slashed):
            continue
        parts = PurePosixPath(slashed).parts
        if not parts or any(part in {"", ".", ".."} for part in parts):
            continue
        norm = PurePosixPath(slashed).as_posix()
        if norm not in seen:
            seen.add(norm)
            out.append((norm, norm))
    return out


def _clean_candidate_rel_path(raw: Any) -> str | None:
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        return None
    if is_system_header_location(raw):
        return None
    slashed = raw.strip().replace("\\", "/")
    if slashed.startswith("/workspace/"):
        inner = posixpath.normpath(slashed[len("/workspace/"):])
        if inner in {"", ".", ".."} or inner.startswith(("../", "/")):
            return None
        slashed = inner
    else:
        if ".." in PurePosixPath(slashed).parts:
            return None
        while slashed.startswith("./"):
            slashed = slashed[2:]
    if (
        not slashed
        or slashed.startswith("/")
        or slashed.startswith("<external-path>/")
        or _WINDOWS_DRIVE_RE.match(slashed)
    ):
        return None
    parts = PurePosixPath(slashed).parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        return None
    return PurePosixPath(slashed).as_posix()[:512]


def _parse_location_string(loc_str: Any, fallback_line: int = 0) -> tuple[str | None, int | None]:
    if not isinstance(loc_str, str) or not loc_str.strip() or is_system_header_location(loc_str):
        return None, None
    stripped = loc_str.strip()
    match = _LOC_LINE_SUFFIX_RE.match(stripped)
    if match:
        cand = _clean_candidate_rel_path(match.group(1))
        parsed_line = _safe_int(match.group(2), 0)
        if cand is not None:
            eff_line = parsed_line if parsed_line >= 1 else (fallback_line if fallback_line >= 1 else None)
            return cand, eff_line
        return None, None
    cand = _clean_candidate_rel_path(stripped)
    if cand is not None:
        return cand, (fallback_line if fallback_line >= 1 else None)
    return None, None


def _extract_source_file_and_line(
    fn: Mapping[str, Any],
    *,
    dominating_guards: Sequence[Mapping[str, Any]] = (),
    allow_guard_fallback: bool = True,
) -> tuple[str | None, int | None]:
    raw_file = fn.get("source_file")
    raw_line = (
        fn.get("source_line")
        if fn.get("source_line") is not None
        else fn.get("source_line_start")
        if fn.get("source_line_start") is not None
        else fn.get("line")
    )
    line_num = _safe_int(raw_line, 0)
    if isinstance(raw_file, str) and raw_file.strip():
        if not is_system_header_location(raw_file):
            cand = _clean_candidate_rel_path(raw_file)
            if cand is not None:
                return cand, (line_num if line_num >= 1 else None)
            return None, None

    cand, parsed_line = _parse_location_string(fn.get("source_location"), fallback_line=line_num)
    if cand is not None:
        return cand, parsed_line

    if allow_guard_fallback:
        for guard in dominating_guards:
            if not isinstance(guard, Mapping):
                continue
            g_file = guard.get("source_file")
            g_line = _safe_int(guard.get("source_line"), 0)
            if isinstance(g_file, str) and g_file.strip() and not is_system_header_location(g_file):
                g_cand = _clean_candidate_rel_path(g_file)
                if g_cand is not None:
                    return g_cand, (g_line if g_line >= 1 else None)
            g_cand, g_parsed_line = _parse_location_string(guard.get("source_location"), fallback_line=g_line)
            if g_cand is not None:
                return g_cand, g_parsed_line
    return None, None


def _resolve_source_against_known(
    cand: str | None,
    source_line: int | None,
    normalized_known: Sequence[tuple[str, str]],
) -> tuple[str | None, int | None, str | None]:
    if not cand or not normalized_known:
        return None, None, None
    resolved_line = source_line if (isinstance(source_line, int) and source_line >= 1) else 1
    for orig, rel in normalized_known:
        if cand == rel:
            return orig, resolved_line, "peelf-dwarf-exact"
    suffix = "/" + cand
    matches = [orig for orig, rel in normalized_known if rel.endswith(suffix)]
    if len(matches) == 1:
        return matches[0], resolved_line, "peelf-dwarf-suffix"
    subroot_matches: list[str] = []
    for orig, rel in normalized_known:
        rel_sub = rel[len("source/"):] if rel.startswith("source/") else rel
        if "/" in rel_sub and cand.endswith("/" + rel_sub):
            subroot_matches.append(orig)
    if len(subroot_matches) == 1:
        return subroot_matches[0], resolved_line, "peelf-dwarf-suffix"
    return None, None, None

def _collect_trace_entries(record: Mapping[str, Any], dissection: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    collected: list[Mapping[str, Any]] = []
    for candidate in (
        record.get("entry_to_sink_traces"),
        dissection.get("entry_to_sink_traces"),
        dissection.get("sink_traces"),
        record.get("peelf_trace"),
    ):
        if isinstance(candidate, Mapping):
            if "schema" in candidate and candidate.get("schema") != PEELF_TRACE_SCHEMA:
                continue
            raw_traces = candidate.get("traces")
            if isinstance(raw_traces, Sequence) and not isinstance(raw_traces, (str, bytes)):
                for item in raw_traces:
                    if isinstance(item, Mapping):
                        collected.append(item)
        elif isinstance(candidate, Sequence) and not isinstance(candidate, (str, bytes)):
            for item in candidate:
                if isinstance(item, Mapping):
                    collected.append(item)
    return collected


def _normalize_local_buffers(fn: Mapping[str, Any]) -> list[dict[str, Any]]:
    has_explicit_buffers = isinstance(fn.get("local_buffers"), Sequence) and not isinstance(
        fn.get("local_buffers"), (str, bytes)
    )
    raw_items: Sequence[Any] = (
        fn["local_buffers"]
        if has_explicit_buffers
        else fn.get("locals")
        if isinstance(fn.get("locals"), Sequence) and not isinstance(fn.get("locals"), (str, bytes))
        else ()
    )
    buffers: list[dict[str, Any]] = []
    for item in raw_items[:16]:
        if isinstance(item, str):
            text_val = item.strip()[:96]
            if text_val:
                buffers.append({"name": "", "type": text_val, "byte_size": 0, "is_buffer": True})
            continue
        if not isinstance(item, Mapping):
            continue
        byte_size = max(
            0,
            _safe_int(
                item.get("byte_size")
                if item.get("byte_size") is not None
                else item.get("size")
                if item.get("size") is not None
                else item.get("length"),
                0,
            ),
        )
        raw_type = str(item.get("type") or item.get("element_type") or "").strip()[:96]
        if not has_explicit_buffers:
            if "is_buffer" in item:
                if not bool(item.get("is_buffer")):
                    continue
            elif "[" not in raw_type and byte_size < 4 and not bool(item.get("buffer")):
                continue
        if byte_size > 1 and "[" not in raw_type and raw_type.lower() in {"", "char", "unsigned char", "uint8_t", "int8_t", "byte"}:
            buf_type = f"{raw_type or 'char'}[{byte_size}]"
        elif not raw_type and byte_size > 0:
            buf_type = f"char[{byte_size}]"
        else:
            buf_type = raw_type
        entry: dict[str, Any] = {
            "name": str(item.get("name") or "")[:96],
            "type": buf_type[:96],
            "byte_size": byte_size,
            "is_buffer": True,
        }
        loc_off = str(
            item.get("location_or_offset")
            if item.get("location_or_offset") is not None
            else item.get("stack_offset")
            if item.get("stack_offset") is not None
            else item.get("offset") or ""
        ).strip()
        if loc_off:
            entry["location_or_offset"] = loc_off[:64]
        if item.get("source"):
            entry["source"] = str(item.get("source"))[:32]
        buffers.append(entry)
    return buffers


def extract_indexable_dissected_functions(
    record: Mapping[str, Any],
    *,
    known_source_paths: Iterable[str] = (),
) -> list[dict[str, Any]]:
    """Extract sanitized, bounded ``binary_function`` entities from ``peelf_binary_dissection``."""
    if not isinstance(record, Mapping):
        return []
    dissection = record.get("peelf_binary_dissection")
    if not isinstance(dissection, Mapping) or dissection.get("schema") != PEELF_DISSECTION_SCHEMA:
        return []

    raw_fns: Sequence[Any] | None = None
    for fn_key in ("functions", "dissected_functions"):
        cand_fns = dissection.get(fn_key)
        if isinstance(cand_fns, Sequence) and not isinstance(cand_fns, (str, bytes)) and len(cand_fns) > 0:
            raw_fns = cand_fns
            break
    if raw_fns is None:
        return []

    trace_entries = _collect_trace_entries(record, dissection)
    normalized_known = _normalize_known_paths(known_source_paths)
    binary_artifact_id = str(record.get("artifact_id") or "")[:128]
    binary_sha256 = str(record.get("sha256") or "")[:64]
    project = str(record.get("project") or "")[:128]
    shard = str(record.get("shard") or "")[:128]

    extracted: list[dict[str, Any]] = []
    seen_identities: set[tuple[str, str]] = set()

    for fn in raw_fns[:_MAX_INDEXED_DISSECT_FUNCTIONS]:
        if not isinstance(fn, Mapping):
            continue
        fn_va = _format_va(
            fn.get("va")
            if fn.get("va") is not None
            else fn.get("virtual_address")
            if fn.get("virtual_address") is not None
            else fn.get("address")
        )
        fn_va_norm = _norm_va(fn_va)
        fn_name = str(
            fn.get("function")
            or fn.get("name")
            or fn.get("symbol")
            or fn.get("demangled_name")
            or fn.get("demangled_symbol")
            or fn.get("query")
            or (f"sub_{fn_va}" if fn_va else "")
        ).strip()[:256]
        if not fn_name:
            continue
        dedup_key = (fn_va, fn_name)
        if dedup_key in seen_identities:
            continue
        seen_identities.add(dedup_key)

        demangled_raw = str(
            fn.get("demangled_name")
            or fn.get("demangled_symbol")
            or ""
        ).strip()[:256]
        demangled_name: str | None = demangled_raw if demangled_raw else None
        raw_sym = str(fn.get("symbol") or fn.get("raw_symbol") or fn_name).strip()[:256]

        candidate_names: set[str] = set()
        for sym_cand in (fn_name, raw_sym, demangled_raw):
            if sym_cand:
                candidate_names.add(sym_cand)
                stripped_sym = _strip_sym_suffix(sym_cand)
                if stripped_sym:
                    candidate_names.add(stripped_sym)
                if "(" in stripped_sym:
                    bare_sym = stripped_sym.split("(", 1)[0].strip()
                    if bare_sym:
                        candidate_names.add(bare_sym)

        def _matches_fn(sym_val: Any, va_val: Any = None) -> bool:
            if fn_va_norm and va_val is not None and _norm_va(va_val) == fn_va_norm:
                return True
            s_val = str(sym_val or "").strip()
            if not s_val:
                return False
            return s_val in candidate_names or _strip_sym_suffix(s_val) in candidate_names

        posture = fn.get("posture") if isinstance(fn.get("posture"), Mapping) else {}
        fn_size = max(0, _safe_int(fn.get("size"), 0))
        stack_frame_bytes = max(
            0,
            _safe_int(
                fn.get("stack_frame_bytes")
                if fn.get("stack_frame_bytes") is not None
                else posture.get("stack_frame_bytes"),
                0,
            ),
        )
        has_stack_canary = bool(
            fn["has_stack_canary"]
            if "has_stack_canary" in fn and fn["has_stack_canary"] is not None
            else posture.get("has_stack_canary", False)
        )
        has_ibt_endbr = bool(
            fn["has_ibt_endbr"]
            if "has_ibt_endbr" in fn and fn["has_ibt_endbr"] is not None
            else fn["has_indirect_branch_tracking"]
            if "has_indirect_branch_tracking" in fn and fn["has_indirect_branch_tracking"] is not None
            else posture["has_ibt_endbr"]
            if "has_ibt_endbr" in posture and posture["has_ibt_endbr"] is not None
            else posture.get("has_indirect_branch_tracking", False)
        )

        raw_params = fn.get("parameters") if fn.get("parameters") is not None else fn.get("params")
        parameters: list[Any] = []
        if isinstance(raw_params, Sequence) and not isinstance(raw_params, (str, bytes)):
            for p_item in raw_params[:16]:
                san_p = _sanitize_dissection_value(p_item, depth=1)
                if san_p is not None:
                    parameters.append(san_p)

        local_buffers = _normalize_local_buffers(fn)

        raw_cfg = fn.get("cfg_summary") if isinstance(fn.get("cfg_summary"), Mapping) else {}
        cfg_summary: dict[str, Any] = {}
        if raw_cfg:
            cfg_summary = {
                "block_count": max(0, _safe_int(raw_cfg.get("block_count"), 0)),
                "edge_count": max(0, _safe_int(raw_cfg.get("edge_count"), 0)),
                "cyclomatic_complexity": max(0, _safe_int(raw_cfg.get("cyclomatic_complexity"), 0)),
                "loop_header_count": (
                    max(0, _safe_int(raw_cfg.get("loop_header_count"), 0))
                    if raw_cfg.get("loop_header_count") is not None
                    else len(raw_cfg.get("loop_headers") or ())
                    if isinstance(raw_cfg.get("loop_headers"), Sequence)
                    else 0
                ),
            }

        collected_guards: list[dict[str, Any]] = []
        seen_guards: set[tuple[str, str, str]] = set()

        def _add_guard(raw_g: Any) -> None:
            if len(collected_guards) >= 128 or not isinstance(raw_g, Mapping):
                return
            comp_g = _compact_guard(raw_g) if ("comparison" in raw_g or "branch" in raw_g or "address" in raw_g) else _sanitize_dissection_value(raw_g, depth=1)
            if not isinstance(comp_g, dict) or not comp_g:
                return
            g_key = (
                str(comp_g.get("address") or ""),
                str(comp_g.get("comparison") or ""),
                str(comp_g.get("branch") or ""),
            )
            if g_key not in seen_guards:
                seen_guards.add(g_key)
                collected_guards.append(comp_g)

        for own_g in (fn.get("dominating_guards") or ()):
            _add_guard(own_g)
        for cfg_g in (raw_cfg.get("guard_branches") or ()):
            _add_guard(cfg_g)

        fn_sink_traces: list[dict[str, Any]] = []
        seen_traces: set[tuple[str, str, tuple[str, ...], str]] = set()

        for tr in trace_entries:
            sink_sym = str(tr.get("sink_symbol") or tr.get("sink") or tr.get("sink_query") or "").strip()[:128]
            direct_count = max(0, _safe_int(tr.get("direct_caller_count"), 0))
            raw_paths = tr.get("paths")
            path_items: Sequence[Mapping[str, Any]] = (
                [p for p in raw_paths if isinstance(p, Mapping)]
                if isinstance(raw_paths, Sequence) and not isinstance(raw_paths, (str, bytes)) and raw_paths
                else [tr]
            )
            for path_obj in path_items:
                entry_sym = str(path_obj.get("entry_symbol") or path_obj.get("entry") or tr.get("entry_symbol") or tr.get("entry") or "").strip()[:128]
                raw_hops = path_obj.get("hops")
                hops = (
                    [h for h in raw_hops if isinstance(h, Mapping)]
                    if isinstance(raw_hops, Sequence) and not isinstance(raw_hops, (str, bytes))
                    else []
                )
                matched_trace = False
                matched_call_site = ""
                chain: list[str] = []
                if hops:
                    for h_idx, hop in enumerate(hops):
                        caller_s = str(hop.get("caller") or hop.get("function") or "").strip()[:128]
                        callee_s = str(hop.get("callee") or "").strip()[:128]
                        if h_idx == 0 and caller_s:
                            chain.append(caller_s)
                        if callee_s:
                            chain.append(callee_s)
                        caller_match = _matches_fn(
                            caller_s,
                            hop.get("caller_va") if hop.get("caller_va") is not None else hop.get("function_va") if hop.get("function_va") is not None else hop.get("va"),
                        )
                        callee_match = _matches_fn(callee_s, hop.get("callee_va"))
                        if caller_match:
                            matched_trace = True
                            if not matched_call_site and hop.get("call_site_va"):
                                matched_call_site = _format_va(hop.get("call_site_va"))
                            for h_guard in (hop.get("dominating_guards") or ()):
                                _add_guard(h_guard)
                        elif callee_match:
                            matched_trace = True
                else:
                    top_caller = path_obj.get("caller") or path_obj.get("function") or tr.get("function") or tr.get("caller")
                    top_callee = path_obj.get("callee") or tr.get("callee")
                    top_va = path_obj.get("va") or path_obj.get("caller_va") or tr.get("va") or tr.get("function_va")
                    if _matches_fn(top_caller, top_va) or _matches_fn(top_callee):
                        matched_trace = True
                        if path_obj.get("call_site_va") or tr.get("call_site_va"):
                            matched_call_site = _format_va(path_obj.get("call_site_va") or tr.get("call_site_va"))
                        for t_guard in (path_obj.get("dominating_guards") or tr.get("dominating_guards") or ()):
                            _add_guard(t_guard)
                        for sym_part in (entry_sym, str(top_caller or "").strip()[:128], sink_sym or str(top_callee or "").strip()[:128]):
                            if sym_part and (not chain or chain[-1] != sym_part):
                                chain.append(sym_part)

                if not matched_trace and (_matches_fn(entry_sym) or _matches_fn(sink_sym)):
                    matched_trace = True

                if matched_trace and len(fn_sink_traces) < _MAX_INDEXED_SINK_TRACES_PER_FUNCTION:
                    eff_sink = sink_sym or (chain[-1] if chain else "")
                    eff_entry = entry_sym or (chain[0] if chain else fn_name)
                    t_key = (eff_sink, eff_entry, tuple(chain[:12]), matched_call_site)
                    if t_key not in seen_traces:
                        seen_traces.add(t_key)
                        trace_rec: dict[str, Any] = {
                            "sink_symbol": eff_sink,
                            "entry_symbol": eff_entry,
                            "call_chain": chain[:12],
                        }
                        if matched_call_site:
                            trace_rec["call_site_va"] = matched_call_site
                        if direct_count > 0:
                            trace_rec["direct_caller_count"] = direct_count
                        fn_sink_traces.append(trace_rec)

        collected_guards.sort(key=_guard_priority_rank)
        dominating_guards = collected_guards[:_MAX_INDEXED_GUARDS_PER_FUNCTION]

        raw_pseudo = fn.get("decompiled_pseudo_c") if fn.get("decompiled_pseudo_c") is not None else fn.get("pseudo_c")
        decompiled_pseudo_c = raw_pseudo[:_MAX_PSEUDO_C_CHARS] if isinstance(raw_pseudo, str) and raw_pseudo.strip() else None

        fn_is_boilerplate = (
            is_boilerplate_or_stl_symbol(fn_name)
            or is_boilerplate_or_stl_symbol(raw_sym)
            or (bool(demangled_name) and is_boilerplate_or_stl_symbol(demangled_name))
        )
        source_file, source_line = _extract_source_file_and_line(
            fn,
            dominating_guards=collected_guards,
            allow_guard_fallback=not fn_is_boilerplate,
        )
        matched_source_path, matched_line, mapping_method = _resolve_source_against_known(
            source_file,
            source_line,
            normalized_known,
        )

        summary_parts = [fn_name]
        if demangled_name and demangled_name != fn_name:
            summary_parts.append(f"({demangled_name})")
        if fn_va:
            summary_parts.append(f"va={fn_va}")
        summary_parts.append(f"frame={stack_frame_bytes}B")
        summary_parts.append(f"canary={has_stack_canary}")
        if local_buffers:
            buf_labels = [
                f"{b['name']}:{b['type']}" if b.get("name") and b.get("type") else (b.get("type") or b.get("name") or "")
                for b in local_buffers[:6]
            ]
            buf_labels = [lbl for lbl in buf_labels if lbl]
            if buf_labels:
                summary_parts.append("buffers=" + ",".join(buf_labels))
        if source_file:
            summary_parts.append(f"{source_file}:{source_line}" if source_line else source_file)
        summary_text = " ".join(summary_parts)

        raw_payload: dict[str, Any] = {
            "function": fn_name,
            "demangled_name": demangled_name,
            "va": fn_va,
            "size": fn_size,
            "stack_frame_bytes": stack_frame_bytes,
            "has_stack_canary": has_stack_canary,
            "has_ibt_endbr": has_ibt_endbr,
            "parameters": parameters,
            "local_buffers": local_buffers,
            "cfg_summary": cfg_summary,
            "dominating_guards": dominating_guards[:_MAX_INDEXED_GUARDS_PER_FUNCTION],
            "sink_traces": fn_sink_traces[:_MAX_INDEXED_SINK_TRACES_PER_FUNCTION],
            "decompiled_pseudo_c": decompiled_pseudo_c,
            "source_file": source_file,
            "source_line": source_line,
            "binary_artifact_id": binary_artifact_id,
            "binary_sha256": binary_sha256,
            "project": project,
            "shard": shard,
            "producer": f"{TOOL_ID}:{PEELF_DISSECTION_SCHEMA}",
        }
        sanitized_payload = _sanitize_dissection_value(raw_payload, depth=0)

        extracted.append({
            "function": fn_name,
            "name": fn_name,
            "demangled_name": demangled_name,
            "va": fn_va,
            "size": fn_size,
            "stack_frame_bytes": stack_frame_bytes,
            "has_stack_canary": has_stack_canary,
            "has_ibt_endbr": has_ibt_endbr,
            "parameters": parameters,
            "local_buffers": local_buffers,
            "cfg_summary": cfg_summary,
            "dominating_guards": dominating_guards[:_MAX_INDEXED_GUARDS_PER_FUNCTION],
            "sink_traces": fn_sink_traces[:_MAX_INDEXED_SINK_TRACES_PER_FUNCTION],
            "decompiled_pseudo_c": decompiled_pseudo_c,
            "source_file": source_file,
            "source_line": source_line,
            "matched_source_path": matched_source_path,
            "matched_line": matched_line,
            "mapping_method": mapping_method,
            "summary": summary_text,
            "payload": sanitized_payload,
        })

    return extracted


def summarize_case_peelf_dissection(records: Sequence[Mapping[str, Any]]) -> dict[str, Any] | None:
    """Aggregate ``peelf_binary_dissection`` across inspected case artifacts for the LLM summary."""
    entries: list[dict[str, Any]] = []
    for rec in records:
        if not isinstance(rec, Mapping):
            continue
        dissection = rec.get("peelf_binary_dissection")
        if not isinstance(dissection, Mapping):
            continue
        entries.append({
            "artifact_id": rec.get("artifact_id"),
            "sha256": rec.get("sha256"),
            "format": rec.get("format"),
            "kind": rec.get("kind"),
            "architecture": dissection.get("architecture"),
            "functions": list(dissection.get("functions") or ())[:6],
            "sink_traces": list(dissection.get("sink_traces") or ())[:6],
            "clr": dissection.get("clr"),
            "rtti": dissection.get("rtti"),
            **({"gaps": list(dissection["gaps"])} if dissection.get("gaps") else {}),
        })
    if not entries:
        return None
    return {
        "schema": PEELF_DISSECTION_SCHEMA,
        "inspected_binary_count": len(entries),
        "binaries": entries[:8],
    }


def _load_bound_catalog(
    repository_root: Path,
    run_root: Path,
    resolved_config_sha256: str | None = None,
    *,
    require_resolved_config: bool = False,
) -> ContainerCatalog | None:
    resolved_file = run_root / "data" / "configuration" / "resolved.json"
    if require_resolved_config and not resolved_file.is_file():
        return None
    catalog = load_catalog(repository_root)
    if TOOL_ID not in catalog.tools:
        return None
    tool = catalog.tool(TOOL_ID)
    if resolved_file.is_file():
        try:
            base_sha = resolved_configuration_identity(run_root)
            if resolved_config_sha256 is not None and resolved_config_sha256 != base_sha:
                record = configuration_snapshot(run_root, resolved_config_sha256).document
            else:
                record = json.loads(resolved_file.read_text(encoding="utf-8"))
            images = ((record.get("configuration_host_pins") or {}).get("document") or {}).get("images")
            if isinstance(images, Mapping) and isinstance(images.get(tool.tag), str):
                tool = replace(tool, expected_image_id=images[tool.tag])
                catalog = replace(catalog, tools=MappingProxyType({**catalog.tools, TOOL_ID: tool}))
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
            if require_resolved_config:
                return None
    return catalog


def _companion_debug_candidates(binary_path: Path) -> list[Path]:
    parent = binary_path.parent
    return [
        parent / f"{binary_path.name}.debug",
        parent / f"{binary_path.stem}.debug",
        parent / f"{binary_path.stem}.pdb",
        parent / ".debug" / f"{binary_path.name}.debug",
    ]


def has_companion_debug_file(binary_path: Path) -> bool:
    """Whether the build left symbols beside this binary, of any size."""
    return any(cand.is_file() and not cand.is_symlink() for cand in _companion_debug_candidates(binary_path))


# The largest symbol file the viewer has processed within 1 GiB of memory is 161 MiB.
_MAX_COMPANION_DEBUG_BYTES = 170 * 1024 * 1024


def _find_companion_debug_files(
        binary_path: Path, run_root: Path, failures: list[str] | None = None) -> list[Path]:
    resolved_run = run_root.resolve()
    candidates = _companion_debug_candidates(binary_path)
    found: list[Path] = []
    seen: set[Path] = set()
    for cand in candidates:
        if cand.is_symlink() or not cand.is_file():
            continue
        resolved = cand.resolve()
        if resolved_run not in resolved.parents or resolved in seen:
            continue
        if resolved.stat().st_size > _MAX_COMPANION_DEBUG_BYTES:
            if failures is not None:
                failures.append("binary dissection ran without a companion symbol file larger than "
                                f"{_MAX_COMPANION_DEBUG_BYTES // (1024 * 1024)} MiB")
            continue
        seen.add(resolved)
        found.append(resolved)
    return found[:2]


_QUERY_FAILURE = "the viewer exited with code 1, as it does when no requested symbol resolves"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_DISSECTION_CACHE_MAX = 128
_DISSECTION_CACHE_LOCK = threading.RLock()
_DISSECTION_CACHE: OrderedDict[tuple[Any, ...], dict[str, Any]] = OrderedDict()


def _stage_readonly_input(src: Path, dst: Path) -> None:
    """Hard-link ``src`` to ``dst`` for read-only container staging; fall back to copy on ``OSError``."""
    dst.unlink(missing_ok=True)
    try:
        os.link(src, dst)
    except OSError:
        shutil.copyfile(src, dst)


def harvest_peelf_binary_dissection(
    binary_path: Path,
    *,
    record: Mapping[str, Any],
    run_root: Path,
    repository_root: Path,
    scratch_parent: Path,
    debug_files: Sequence[Path] = (),
    resolved_config_sha256: str | None = None,
    executor_factory: ExecutorFactory | None = None,
    dissection_cache: MutableMapping[Any, dict[str, Any]] | None = None,
    failures: list[str] | None = None,
) -> dict[str, Any] | None:
    """Run ``tool-exe-viewer`` on ``binary_path`` when available, returning a bounded summary.

    ``failures`` receives a message when the tool ran but its result could not be used, or could be
    used only without symbols. When a summary is still returned its ``gaps`` lists the same
    messages, so an empty ``functions`` or ``sink_traces`` is never mistaken for a clean result. An
    unavailable tool or an ineligible binary adds nothing.
    """
    failures = [] if failures is None else failures
    fmt = str(record.get("format") or "")
    kind = str(record.get("kind") or "")
    if fmt not in {"ELF", "PE", "PE/COFF", "Mach-O"} or kind in {"object", "archive", "unsupported", "malformed"}:
        return None
    if binary_path.is_symlink() or not binary_path.is_file():
        return None

    try:
        catalog = _load_bound_catalog(
            repository_root,
            run_root,
            resolved_config_sha256,
            require_resolved_config=(executor_factory is None),
        )
        if catalog is None:
            return None
        tool = catalog.tool(TOOL_ID)
        executor = (
            executor_factory(catalog, run_root)
            if executor_factory is not None
            else ContainerExecutor(catalog, run_root)
        )
        executor.resolve_image(tool)
    except (ImageUnavailableError, KeyError, OSError, RuntimeError, ValueError):
        return None

    all_debug = list(debug_files) or _find_companion_debug_files(binary_path, run_root, failures)
    valid_debug: list[Path] = []
    debug_stamp: list[tuple[int, int, str]] = []
    for dbg in all_debug[:2]:
        if dbg.is_symlink() or not dbg.is_file():
            continue
        try:
            st = dbg.stat()
        except OSError:
            continue
        valid_debug.append(dbg)
        debug_stamp.append((st.st_size, st.st_mtime_ns, str(dbg)))

    bin_sha256 = str(record.get("sha256") or "").strip().lower()
    cache_key: tuple[Any, ...] | None = None
    if _SHA256_HEX_RE.fullmatch(bin_sha256) and (executor_factory is None or dissection_cache is not None):
        cache_key = (
            bin_sha256,
            tuple(debug_stamp),
            str(resolved_config_sha256 or ""),
            tool.tag,
            tool.version,
            str(tool.expected_image_id or ""),
            # These choose the sinks and functions to ask for, and can differ for identical bytes.
            hashlib.sha256(canonical_json({field: record.get(field) for field in (
                "imports", "exports", "symbols", "entry_to_sink_traces")})).hexdigest(),
        )
        if dissection_cache is not None:
            cached_summary = dissection_cache.get(cache_key)
            if cached_summary is not None:
                failures.extend(cached_summary.get("gaps", ()))
                return copy.deepcopy(cached_summary)
        else:
            with _DISSECTION_CACHE_LOCK:
                cached_summary = _DISSECTION_CACHE.get(cache_key)
                if cached_summary is not None:
                    _DISSECTION_CACHE.move_to_end(cache_key)
                    failures.extend(cached_summary.get("gaps", ()))
                    return copy.deepcopy(cached_summary)

    work_dir = scratch_parent / f"peelf-{str(record.get('artifact_id') or binary_path.name)[:16]}"
    stage_in = work_dir / "input"
    scratch = work_dir / "scratch"
    shutil.rmtree(work_dir, ignore_errors=True)
    stage_in.mkdir(parents=True, exist_ok=True)
    scratch.mkdir(parents=True, exist_ok=True)

    try:
        bin_name = f"target_{binary_path.name}"
        _stage_readonly_input(binary_path, stage_in / bin_name)
        debug_argv: list[str] = []
        for idx, dbg in enumerate(valid_debug):
            dbg_name = f"debug_{idx:02d}_{dbg.name}"
            _stage_readonly_input(dbg, stage_in / dbg_name)
            debug_argv.extend(["--debug-file", f"/target/{dbg_name}"])

        gaps: list[str] = []

        def _record_gap(message: str) -> None:
            gaps.append(message)
            failures.append(message)

        def _run_json(extra_args: Sequence[str], out_name: str) -> tuple[Mapping[str, Any] | None, str]:
            """The pass's document, or None and why there is none."""
            out_file = scratch / out_name
            out_file.unlink(missing_ok=True)
            argv = (
                tool.executable,
                "--headless",
                f"/target/{bin_name}",
                *debug_argv,
                *extra_args,
                "--format",
                "json",
                "--output",
                f"/scratch/{out_name}",
            )
            res = executor.execute(
                ExecutionRequest(
                    tool_id=TOOL_ID,
                    argv=argv,
                    target_root=stage_in,
                    scratch_root=scratch,
                    working_directory="/scratch",
                    file_size_limit_bytes=_MAX_JSON_OUTPUT_BYTES,
                    memory=_VIEWER_MEMORY,
                    accepted_exit_codes=frozenset({0, 1}),
                )
            )
            if res.oom_killed:
                return None, f"it reached the {_VIEWER_MEMORY} memory limit"
            if res.timed_out:
                return None, "it reached the time limit"
            if res.file_size_limit_reached:
                return None, "it reached the output size limit"
            if res.exit_code == 1:
                return None, _QUERY_FAILURE
            if res.exit_code != 0:
                return None, f"the viewer exited with code {res.exit_code}"
            if not out_file.is_file() or out_file.is_symlink():
                return None, "the viewer wrote no output"
            if out_file.stat().st_size > _MAX_JSON_OUTPUT_BYTES:
                return None, "it reached the output size limit"
            try:
                loaded = json.loads(out_file.read_text(encoding="utf-8"))
            except ValueError:
                loaded = None
            return (loaded, "") if isinstance(loaded, Mapping) else (None, "its output was not a JSON object")

        def _run_query_pass(name: str, results: str, extra_args: Sequence[str], out_name: str) -> Mapping[str, Any] | None:
            doc, reason = _run_json(extra_args, out_name)
            # The audit already read these symbols, so an unanswered query is no reason to drop them.
            if doc is None and debug_argv and reason != _QUERY_FAILURE:
                debug_argv.clear()
                first_reason = reason
                doc, reason = _run_json(extra_args, out_name)
                _record_gap(f"binary dissection {name} pass was repeated without the companion symbol file because "
                            f"{first_reason}; symbols were not used from this pass on")
            if doc is None:
                _record_gap(f"binary dissection {name} pass gave no result because {reason}; {results} are missing "
                            "for this binary and must not be read as an absence of findings")
            return doc

        audit_doc, _ = _run_json(("--clr", "--rtti", "--no-builtin-rules"), "audit.json")
        if audit_doc is None and debug_argv:
            debug_argv.clear()
            audit_doc, _ = _run_json(("--clr", "--rtti", "--no-builtin-rules"), "audit.json")
            if audit_doc is not None:
                _record_gap("binary dissection ran without the companion symbol file, which the viewer could not process")
        if audit_doc is None:
            failures.append("binary dissection failed or exceeded its limits")
            return None

        trace_doc: Mapping[str, Any] | None = None
        sink_imports = select_dangerous_imports(
            audit_doc,
            record=record,
            max_sinks=_MAX_TRACE_SINKS,
        )
        if sink_imports:
            trace_args: list[str] = []
            for sink in sink_imports:
                trace_args.extend(["--trace-to", sink])
            trace_args.extend(["--max-depth", "8"])
            trace_doc = _run_query_pass("sink-trace", "call chains to dangerous functions", trace_args, "trace.json")

        dissect_doc: Mapping[str, Any] | None = None
        dissect_fns = select_dissection_functions(
            audit_doc,
            trace_doc,
            record=record,
            max_functions=_MAX_DISSECT_FUNCTIONS,
        )
        if dissect_fns:
            dissect_args: list[str] = []
            for fn_sym in dissect_fns:
                dissect_args.extend(["--dissect", fn_sym])
            dissect_args.extend(["--max-instructions", "128", "--max-xrefs", "32"])
            dissect_doc = _run_query_pass("function", "function details", dissect_args, "dissect.json")

        summary = summarize_peelf_dissection_bundle(
            audit_doc,
            dissect_doc=dissect_doc,
            trace_doc=trace_doc,
            tool_version=tool.version,
        )
        if gaps:
            summary["gaps"] = gaps
        if cache_key is not None:
            if dissection_cache is not None:
                dissection_cache[cache_key] = copy.deepcopy(summary)
            else:
                with _DISSECTION_CACHE_LOCK:
                    _DISSECTION_CACHE[cache_key] = copy.deepcopy(summary)
                    _DISSECTION_CACHE.move_to_end(cache_key)
                    while len(_DISSECTION_CACHE) > _DISSECTION_CACHE_MAX:
                        _DISSECTION_CACHE.popitem(last=False)
        return summary
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        failures.append(f"binary dissection failed ({type(exc).__name__})")
        return None
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
