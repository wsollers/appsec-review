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

from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
import json
from pathlib import Path, PurePosixPath
import shutil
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
    "printf",
    "fprintf",
    "vprintf",
    "vfprintf",
    "syslog",
    "gets",
    "SSL_CTX_set_cipher_list",
    "EVP_MD5",
)

_SKIP_BOILERPLATE_SYMBOLS = frozenset({
    "_init",
    "_fini",
    "_start",
    "__libc_start_main",
    "__libc_csu_init",
    "__libc_csu_fini",
    "__gmon_start__",
    "__cxa_finalize",
    "deregister_tm_clones",
    "register_tm_clones",
    "__do_global_dtors_aux",
    "frame_dummy",
})

_MAX_JSON_OUTPUT_BYTES = 16 * 1024 * 1024
_MAX_DISSECT_FUNCTIONS = 8
_MAX_TRACE_SINKS = 8
_MAX_LOCALS_PER_FUNCTION = 10
_MAX_GUARDS_PER_FUNCTION = 10
_MAX_PATHS_PER_SINK = 3
_MAX_HOPS_PER_PATH = 8
_MAX_PINVOKE_ENTRIES = 24
_MAX_RTTI_CLASSES = 16
_MAX_RTTI_VTABLES = 16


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


def _compact_guard(guard: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "address": str(guard.get("address") or "")[:32],
        "comparison": str(guard.get("comparison") or "")[:160],
        "branch": str(guard.get("branch") or "")[:64],
    }
    arm = str(guard.get("arm_toward_call") or "").strip()
    if arm:
        out["arm_toward_call"] = arm[:32]
    loc = _clean_source_loc(guard.get("source_file"), guard.get("source_line"))
    if loc:
        out["source_location"] = loc
    return out


def select_dangerous_imports(
    audit_doc: Mapping[str, Any],
    *,
    max_sinks: int = _MAX_TRACE_SINKS,
) -> list[str]:
    """Return dangerous sink imports present in ``audit_doc`` in priority order."""
    available_by_base: dict[str, str] = {}

    raw_imports = audit_doc.get("imports")
    if isinstance(raw_imports, Sequence) and not isinstance(raw_imports, (str, bytes)):
        for entry in raw_imports:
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

    selected: list[str] = []
    for sink in DANGEROUS_SINK_IMPORTS:
        if sink in available_by_base:
            selected.append(available_by_base[sink])
            if len(selected) >= max_sinks:
                break
        elif f"__{sink}_chk" in available_by_base:
            selected.append(available_by_base[f"__{sink}_chk"])
            if len(selected) >= max_sinks:
                break
    return selected


def select_dissection_functions(
    audit_doc: Mapping[str, Any],
    trace_doc: Mapping[str, Any] | None = None,
    *,
    max_functions: int = _MAX_DISSECT_FUNCTIONS,
) -> list[str]:
    """Select top sink-calling functions from ``trace_doc`` plus top defined functions."""
    chosen: list[str] = []
    seen: set[str] = set()

    def _add(sym: str) -> None:
        cleaned = str(sym or "").strip()
        if (
            not cleaned
            or cleaned in seen
            or _strip_sym_suffix(cleaned) in _SKIP_BOILERPLATE_SYMBOLS
            or cleaned.startswith("sub_0x0")
        ):
            return
        seen.add(cleaned)
        chosen.append(cleaned)

    if isinstance(trace_doc, Mapping):
        raw_traces = trace_doc.get("traces")
        if isinstance(raw_traces, Sequence) and not isinstance(raw_traces, (str, bytes)):
            # Direct callers of sinks first, then upstream entry/hop callers.
            upstream_callers: list[str] = []
            for trace in raw_traces:
                if not isinstance(trace, Mapping):
                    continue
                for path in trace.get("paths") or ():
                    if not isinstance(path, Mapping):
                        continue
                    hops = [h for h in (path.get("hops") or ()) if isinstance(h, Mapping)]
                    if hops:
                        _add(str(hops[-1].get("caller") or ""))
                        for hop in hops[:-1]:
                            upstream_callers.append(str(hop.get("caller") or ""))
                    if len(chosen) >= max_functions:
                        return chosen[:max_functions]
            for caller in upstream_callers:
                if len(chosen) >= max_functions:
                    return chosen[:max_functions]
                _add(caller)

    raw_symbols = audit_doc.get("symbols")
    if isinstance(raw_symbols, Sequence) and not isinstance(raw_symbols, (str, bytes)):
        defined_fns: list[tuple[int, int, str]] = []
        for idx, sym in enumerate(raw_symbols):
            if not isinstance(sym, Mapping):
                continue
            va = int(sym.get("virtual_address") or 0)
            size = int(sym.get("size") or 0)
            sym_type = sym.get("type")
            # ELF STT_FUNC == 2; also accept positive-sized defined code symbols when type is string/omitted.
            is_func = sym_type == 2 or str(sym_type).lower() in {"func", "function"}
            if va <= 0 or (size <= 0 and not is_func):
                continue
            if sym.get("dynamic") is True and size <= 0:
                continue
            name = str(sym.get("name") or sym.get("demangled_name") or "").strip()
            base = _strip_sym_suffix(name)
            if not base or base in _SKIP_BOILERPLATE_SYMBOLS or base.startswith("__"):
                continue
            priority = 0 if base == "main" else 1
            defined_fns.append((priority, -size, name))
        defined_fns.sort()
        for _prio, _neg_sz, name in defined_fns:
            if len(chosen) >= max_functions:
                break
            _add(name)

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
    arch = str(
        (dissect_doc or {}).get("architecture")
        or (trace_doc or {}).get("architecture")
        or binary_meta.get("architecture")
        or audit_doc.get("architecture")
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

            merged_guards: list[dict[str, Any]] = []
            seen_guards: set[tuple[str, str, str]] = set()
            for g in (
                *(dominating_by_caller.get(symbol, ())),
                *(dominating_by_caller.get(raw_sym, ())),
                *(cfg.get("guard_branches") or ()),
            ):
                if not isinstance(g, Mapping):
                    continue
                cg = _compact_guard(g) if "comparison" in g else dict(g)
                gkey = (str(cg.get("address") or ""), str(cg.get("comparison") or ""), str(cg.get("branch") or ""))
                if gkey not in seen_guards:
                    seen_guards.add(gkey)
                    merged_guards.append(cg)
                if len(merged_guards) >= _MAX_GUARDS_PER_FUNCTION:
                    break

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
            if src_loc:
                fn_entry["source_location"] = src_loc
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


def _find_companion_debug_files(binary_path: Path, run_root: Path) -> list[Path]:
    resolved_run = run_root.resolve()
    parent = binary_path.parent
    candidates = [
        parent / f"{binary_path.name}.debug",
        parent / f"{binary_path.stem}.debug",
        parent / f"{binary_path.stem}.pdb",
        parent / ".debug" / f"{binary_path.name}.debug",
    ]
    found: list[Path] = []
    seen: set[Path] = set()
    for cand in candidates:
        if cand.is_symlink() or not cand.is_file():
            continue
        resolved = cand.resolve()
        if resolved_run not in resolved.parents or resolved in seen:
            continue
        if resolved.stat().st_size > 256 * 1024 * 1024:
            continue
        seen.add(resolved)
        found.append(resolved)
    return found[:2]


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
) -> dict[str, Any] | None:
    """Run ``tool-exe-viewer`` on ``binary_path`` when available, returning a bounded summary."""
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

    work_dir = scratch_parent / f"peelf-{str(record.get('artifact_id') or binary_path.name)[:16]}"
    stage_in = work_dir / "input"
    scratch = work_dir / "scratch"
    shutil.rmtree(work_dir, ignore_errors=True)
    stage_in.mkdir(parents=True, exist_ok=True)
    scratch.mkdir(parents=True, exist_ok=True)

    try:
        bin_name = f"target_{binary_path.name}"
        shutil.copyfile(binary_path, stage_in / bin_name)
        all_debug = list(debug_files) or _find_companion_debug_files(binary_path, run_root)
        debug_argv: list[str] = []
        for idx, dbg in enumerate(all_debug[:2]):
            if dbg.is_symlink() or not dbg.is_file():
                continue
            dbg_name = f"debug_{idx:02d}_{dbg.name}"
            shutil.copyfile(dbg, stage_in / dbg_name)
            debug_argv.extend(["--debug-file", f"/target/{dbg_name}"])

        def _run_json(extra_args: Sequence[str], out_name: str) -> Mapping[str, Any] | None:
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
                    accepted_exit_codes=frozenset({0, 1}),
                )
            )
            if (
                res.exit_code != 0
                or res.timed_out
                or res.oom_killed
                or res.file_size_limit_reached
                or not out_file.is_file()
                or out_file.is_symlink()
                or out_file.stat().st_size > _MAX_JSON_OUTPUT_BYTES
            ):
                return None
            loaded = json.loads(out_file.read_text(encoding="utf-8"))
            return loaded if isinstance(loaded, Mapping) else None

        audit_doc = _run_json(("--clr", "--rtti", "--no-builtin-rules"), "audit.json")
        if audit_doc is None:
            return None

        trace_doc: Mapping[str, Any] | None = None
        sink_imports = select_dangerous_imports(audit_doc, max_sinks=_MAX_TRACE_SINKS)
        if sink_imports:
            trace_args: list[str] = []
            for sink in sink_imports:
                trace_args.extend(["--trace-to", sink])
            trace_args.extend(["--max-depth", "8"])
            trace_doc = _run_json(trace_args, "trace.json")

        dissect_doc: Mapping[str, Any] | None = None
        dissect_fns = select_dissection_functions(
            audit_doc,
            trace_doc,
            max_functions=_MAX_DISSECT_FUNCTIONS,
        )
        if dissect_fns:
            dissect_args: list[str] = []
            for fn_sym in dissect_fns:
                dissect_args.extend(["--dissect", fn_sym])
            dissect_args.extend(["--max-instructions", "128", "--max-xrefs", "32"])
            dissect_doc = _run_json(dissect_args, "dissect.json")

        return summarize_peelf_dissection_bundle(
            audit_doc,
            dissect_doc=dissect_doc,
            trace_doc=trace_doc,
            tool_version=tool.version,
        )
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError):
        return None
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
