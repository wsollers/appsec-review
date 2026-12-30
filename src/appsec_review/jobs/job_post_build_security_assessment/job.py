from __future__ import annotations

from appsec_review.interchange import GapCode, bounded_gap_messages, producer_gap

from collections.abc import Mapping
from concurrent.futures import as_completed
from dataclasses import asdict, replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import posixpath
import shlex
import shutil
import time
from typing import Any
import zipfile

from appsec_review.indexing.store import accepted_handoff
from appsec_review.config.windows_msvc import uses_windows_container
from appsec_review.jobs.archives import ARCHIVE_ERRORS, blame_archive
from appsec_review.jobs.artifacts import (
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    BUILD_ACTIONS,
    BUILD_ENVIRONMENT,
    BUILD_SECURITY,
    BUILD_SECURITY_DOCUMENTS,
    BUILD_UNITS,
    BUILD_WORKSPACES,
    CATALOG_DOCUMENTS,
    CLANG_AST,
    COMPONENTS,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_BUILD_GRAPH,
    CPP_CASE_MATERIAL,
    CPP_PLAN_AND_SUMMARY,
    DECLARATION_SYMBOLS,
    IMAGE_BUILD_STREAMS,
    INFER_OBSERVATIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    LLVM_IR,
    PLANNING_FEEDBACK_CACHE,
    PROBE_WORKSPACES,
    PROJECT_BUILD_DISPATCH,
    PROJECT_TOPOLOGY_REFINEMENT_INPUTS,
    SOURCE_FILES,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.jobs.cpp_index_scopes import load_accepted_cpp
from appsec_review.jobs.job_language_build import load_accepted_language_build
from appsec_review.jobs.build_bookkeeping import bookkeeping_reason
from appsec_review.jobs.build_outcome import build_succeeded
from appsec_review.jobs.job_project_build.enforcement import gap_text
from appsec_review.inference import Infer, ModelRequest
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind,
    RelationRecord, SourceLocation, index_fingerprint, write_manifest,
)
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor, host_sizing
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.runtime.capacity import CapacityExecutor
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .assessment import (
    GUIDANCE_IDENTITY, NORMALIZER_VERSION, PARSER_VERSION, PROVENANCE_SCHEMA, RULE_VERSION,
    INFERENCE_PROPOSAL_SCHEMA, INFERENCE_RESPONSE_SCHEMA, SCHEMA, PostBuildBounds,
    action_priority_ranks, bound_inference_prompt, build_inference_validation_context,
    command_fingerprint, deterministic_checks, discover_io, has_unexpanded_response_file,
    inspect_binary, normalize_action, parse_post_build_bounds, shard_fingerprint,
    validate_inference,
)
from .build_configuration import recorded_build_configuration
from .peelf_dissection import (
    ExecutorFactory as DissectionExecutorFactory,
    extract_indexable_dissected_functions,
    harvest_peelf_binary_dissection,
    has_companion_debug_file,
    summarize_case_peelf_dissection,
)

JOB_ID = "job_post_build_security_assessment"

PRODUCES = (
    BUILD_SECURITY,
    BUILD_SECURITY_DOCUMENTS,
)

CONSUMES = (
    BUILD_ENVIRONMENT,
    CPP_BUILD_GRAPH,
    CLANG_AST,
    LLVM_IR,
    INFER_OBSERVATIONS,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_PLAN_AND_SUMMARY,
    CPP_CASE_MATERIAL,
    LANGUAGE_TOPOLOGY_REFINEMENT_INPUTS,
    BUILD_ACTIONS,
    JVM_BUILD_ACTIONS,
    LANGUAGE_BUILD_RECEIPTS,
    BUILD_WORKSPACES,
    PROJECT_TOPOLOGY_REFINEMENT_INPUTS,
    PROJECT_BUILD_DISPATCH,
    PROBE_WORKSPACES,
    IMAGE_BUILD_STREAMS,
    PLANNING_FEEDBACK_CACHE,
    ANALYSIS_PLAN,
    ANALYSIS_PLAN_DOCUMENTS,
    TARGET_ARTIFACT_INPUTS,
    SOURCE_FILES,
    DECLARATION_SYMBOLS,
    COMPONENTS,
    TARGET_DOCUMENTS,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
)

PROJECT_TASKS = ("native_units",)
TOPOLOGY = {
    "load": ("accepted_cpp_build",),
    "provenance": PROJECT_TASKS,
    "inspection": PROJECT_TASKS,
    "deterministic": PROJECT_TASKS,
    "inference": PROJECT_TASKS,
    "index": PROJECT_TASKS,
    "publication": ("publish_handoff",),
}


def _artifact(run_root: Path, path: Path, value: Any | None = None) -> dict[str, Any]:
    if value is not None:
        atomic_json(path, value)
    return {"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path),
            "size_bytes": path.stat().st_size}



def _job_run_id(job_ctx: Any) -> str:
    return str(getattr(job_ctx, "run_id", None) or Path(job_ctx.run_root).name)


def _job_output_dir(job_ctx: Any, artifact_spec: Any, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "output_dir"):
        return job_ctx.output_dir(artifact_spec, instance=instance)
    inst = instance or "default"
    attempt_root = getattr(job_ctx, "attempt_root", None)
    if inst == "default" and isinstance(attempt_root, Path):
        base = attempt_root
    else:
        attempt_id = str(getattr(job_ctx, "attempt_id", None) or "attempt_0001")
        base = Path(job_ctx.run_root) / "jobs" / artifact_spec.job / inst / attempt_id
    out = base / "out" / artifact_spec.name
    out.mkdir(parents=True, exist_ok=True)
    return out


def _job_output_file(job_ctx: Any, artifact_spec: Any, filename: str, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "output_file"):
        return job_ctx.output_file(artifact_spec, filename, instance=instance)
    target = _job_output_dir(job_ctx, artifact_spec, instance=instance) / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


def _job_open_sqlite(job_ctx: Any, artifact_spec: Any, filename: str, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "open_sqlite_output"):
        return job_ctx.open_sqlite_output(artifact_spec, filename, instance=instance)
    return _job_output_file(job_ctx, artifact_spec, filename, instance=instance)


def _job_write_json(job_ctx: Any, artifact_spec: Any, filename: str, payload: Any, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "write_json"):
        return job_ctx.write_json(artifact_spec, filename, payload, instance=instance)
    from appsec_review.storage import atomic_json

    target = _job_output_file(job_ctx, artifact_spec, filename, instance=instance)
    atomic_json(target, payload)
    return target


def _job_write_bytes(job_ctx: Any, artifact_spec: Any, filename: str, payload: bytes, *, instance: str = "default") -> Path:
    if hasattr(job_ctx, "write_bytes"):
        return job_ctx.write_bytes(artifact_spec, filename, payload, instance=instance)
    from appsec_review.storage import atomic_bytes

    target = _job_output_file(job_ctx, artifact_spec, filename, instance=instance)
    atomic_bytes(target, payload)
    return target


MAX_BINARY_INSPECTION_WORKERS = 4
_PEELF_DISSECTION_CAP = 8
_PEELF_FAILURE_CAP = 8


def _job_record_gap(job_ctx: Any, gap: Mapping[str, Any], *, unit_id: str | None = None) -> None:
    if hasattr(job_ctx, "record_gap"):
        job_ctx.record_gap(gap, unit_id=unit_id)


def _configured_step_workers(unit: UnitContext, *, default: int = 1) -> int:
    cfg = getattr(unit.job, "config", None)
    if cfg is not None and hasattr(cfg, "step"):
        try:
            return max(1, int(cfg.step(unit.step_id).workers))
        except (KeyError, TypeError, ValueError, AttributeError):
            pass
    return max(1, default)


def _await_ordered_futures(futures: list[Any]) -> list[Any]:
    for done in as_completed(futures):
        if done.exception() is not None:
            for pending in futures:
                pending.cancel()
            done.result()
    return [future.result() for future in futures]


def _peelf_eligible(binary_path: Path, record: Mapping[str, Any]) -> bool:
    fmt = str(record.get("format") or "")
    kind = str(record.get("kind") or "")
    if fmt not in {"ELF", "PE", "PE/COFF", "Mach-O"} or kind in {"object", "archive", "unsupported", "malformed"}:
        return False
    return not binary_path.is_symlink() and binary_path.is_file()


class _BufferedEventLog:
    def __init__(self) -> None:
        self.entries: list[tuple[str, dict[str, Any]]] = []

    def write(self, event: str, **fields: Any) -> None:
        self.entries.append((event, dict(fields)))


class _BufferedJobView:
    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.events = _BufferedEventLog()
        self.gaps: list[tuple[Any, str, str | None]] = []

    def record_gap(
        self,
        gap: Any,
        *,
        instance: str = "default",
        unit_id: str | None = None,
    ) -> None:
        self.gaps.append((gap, instance, unit_id))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _case_doc_path(unit: UnitContext, case_id: str, filename: str) -> Path:
    prefix = "p-" + hashlib.sha256(case_id.encode()).hexdigest()[:12]
    return _job_output_file(unit.job, BUILD_SECURITY_DOCUMENTS, f"{prefix}-{filename}")


def _read_json_artifact(run_root: Path, identity: Mapping[str, Any]) -> Any:
    path = (run_root / str(identity.get("path", ""))).resolve()
    if run_root.resolve() not in path.parents or not path.is_file() or path.is_symlink():
        raise ValueError("accepted upstream artifact is unavailable or outside the run")
    if file_sha256(path) != identity.get("sha256"):
        raise ValueError("accepted upstream artifact identity changed")
    return json.loads(path.read_text(encoding="utf-8"))


def _case_root(unit: UnitContext, case_id: str) -> Path:
    catalog = unit.outputs.get("load.accepted_cpp_build", {}).get("cases", {}).get(case_id)
    if not isinstance(catalog, Mapping):
        try:
            accepted = load_accepted_cpp(unit.job.run_root)
            catalog = accepted["result"]["outputs"]["catalog.projects"]["projects"].get(case_id)
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
            catalog = None
    if isinstance(catalog, Mapping) and isinstance(catalog.get("compile_database"), Mapping):
        _read_json_artifact(unit.job.run_root, catalog["compile_database"])
        root = (unit.job.run_root / str(catalog["compile_database"]["path"])).resolve().parent
        if unit.job.run_root.resolve() not in root.parents:
            raise ValueError("case root escapes the run")
        return root
    for item in resolve_artifact_inputs(unit.job.run_root, replace(CPP_CASE_MATERIAL, optional=True)):
        candidate = (item.path / case_id).resolve()
        if unit.job.run_root.resolve() in candidate.parents and candidate.is_dir() and not candidate.is_symlink():
            return candidate
    default_root = (unit.unit_root / "case-fallback" / case_id).resolve()
    if unit.job.run_root.resolve() not in default_root.parents:
        raise ValueError("case root escapes the run")
    return default_root


def _display(case_id: str) -> str:
    return case_id


def _stage_case(unit: UnitContext, stage: str, case_id: str) -> Mapping[str, Any]:
    value = unit.output(f"{stage}.native_units").get("projects", {}).get(case_id)
    if not isinstance(value, Mapping):
        raise ValueError(f"post-build {stage} output is unavailable for {case_id}")
    return value


def _raw_rows(root: Path) -> list[Mapping[str, Any]]:
    candidates = (root / "build" / "compile_commands.json", root / "source" / "compile_commands.json")
    path = next((item for item in candidates if item.is_file() and not item.is_symlink()), None)
    if path is None or path.stat().st_size > 512 * 1024 * 1024:
        raise ValueError("bounded raw compile database is unavailable")
    rows = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(rows, list) or len(rows) > 250_000 or any(not isinstance(item, Mapping) for item in rows):
        raise ValueError("raw compile database is invalid")
    return rows


def _link_rows(root: Path) -> list[dict[str, Any]]:
    rows = []
    for path in sorted((root / "build").rglob("link.txt"))[:250_000]:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 64 * 1024 * 1024:
            continue
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[:10_000]:
            if line.strip():
                # A command file's location is not evidence of its invocation directory.
                rows.append({"command": line, "origin": path.relative_to(root).as_posix()})
    return rows


def _case_path(value: str, directory: Any, *, root: Path, run_root: Path,
               catalog: Mapping[str, Any]) -> Path | None:
    """Resolve only captured cwd paths and the accepted workspace-to-case copy mapping."""
    value = value.replace("\\", "/")
    if not PurePosixPath(value).is_absolute():
        if not isinstance(directory, str) or not directory:
            return None
        value = posixpath.join(directory.replace("\\", "/"), value)
    receipt, mapping = catalog.get("build_receipt", {}), catalog.get("mapping", {})
    aliases = [(root.as_posix(), root)]
    workspace = receipt.get("workspace")
    if isinstance(workspace, str) and workspace and not PurePosixPath(workspace).is_absolute():
        recipe = receipt.get("recipe", {})
        for relative, local in ((recipe.get("build_dir", mapping.get("build_dir")), root / "build"),
                                (mapping.get("source_dir", mapping.get("root")), root / "source")):
            if not isinstance(relative, str) or PurePosixPath(relative).is_absolute() or ".." in PurePosixPath(relative).parts:
                continue
            for prefix in ("/workspace", (run_root / workspace).as_posix()):
                aliases.append((posixpath.normpath(posixpath.join(prefix, relative)), local))
        if not PurePosixPath(value).is_absolute():
            value = posixpath.join("/workspace", value)
    elif isinstance(receipt.get("protected_compile_commands"), Mapping) and not PurePosixPath(value).is_absolute():
        recipe = receipt.get("recipe", {}) if isinstance(receipt.get("recipe"), Mapping) else {}
        build_rel = recipe.get("build_dir", mapping.get("build_dir", "build"))
        if isinstance(build_rel, str) and build_rel and not PurePosixPath(build_rel).is_absolute() and ".." not in PurePosixPath(build_rel).parts:
            aliases.append((posixpath.normpath(posixpath.join("/workspace", build_rel)), root / "build"))
        aliases.append(("/workspace", root / "source" if (root / "source").is_dir() else root))
        value = posixpath.join("/workspace", value)
    normalized = posixpath.normpath(value)
    for prefix, destination in sorted(aliases, key=lambda pair: -len(pair[0])):
        if normalized == prefix or normalized.startswith(prefix + "/"):
            candidate = destination / normalized[len(prefix):].lstrip("/")
            if candidate.is_symlink():
                return None
            resolved = candidate.resolve()
            return resolved if root == resolved or root in resolved.parents else None
    return None


def _argv(row: Mapping[str, Any]) -> list[str]:
    if isinstance(row.get("argv"), list):
        return [str(item) for item in row["argv"]]
    if isinstance(row.get("arguments"), list):
        return [str(item) for item in row["arguments"]]
    return shlex.split(str(row.get("command", "")), posix=True)


_BUILD_DRIVER_NAMES = frozenset({
    "cmake", "ctest", "cpack", "ninja", "ninja-build", "make", "gmake", "nmake", "msbuild",
})
_INTERNAL_COMPILER_TOOLS = frozenset({"cc1", "cc1plus", "lto1", "f951", "collect2"})
_PROBE_QUERY_FLAGS = frozenset({
    "--help", "-help", "-wl,--help", "--version", "-dumpversion", "-dumpmachine",
    "-print-search-dirs", "-v", "-###", "-e", "/e", "/ep", "/p", "-m", "-mm", "-fsyntax-only",
})


def _skip_protected_capture_row(row: Mapping[str, Any], argv: list[str]) -> bool:
    if not argv or str(argv[0]).startswith("/capture/"):
        return True
    evidence = row.get("evidence") if isinstance(row.get("evidence"), Mapping) else {}
    proc_exec = evidence.get("process_exec") if isinstance(evidence.get("process_exec"), Mapping) else {}
    if str(proc_exec.get("executable", "")).startswith("/capture/"):
        return True
    exe_name = PurePosixPath(str(argv[0]).replace("\\", "/")).name.lower()
    if row.get("tool_kind") == "build-driver" or exe_name in _BUILD_DRIVER_NAMES:
        return True
    if exe_name in _INTERNAL_COMPILER_TOOLS or any(arg in {"-cc1", "-cc1as"} for arg in argv[1:]):
        return True
    path_candidates: list[str] = []
    for key in ("directory", "working_directory", "file", "output"):
        value = row.get(key)
        if isinstance(value, str) and value:
            path_candidates.append(value)
    for field in ("inputs", "outputs"):
        items = row.get(field)
        if isinstance(items, list):
            for entry in items:
                if isinstance(entry, Mapping):
                    for subkey in ("workspace_path", "declared"):
                        val = entry.get(subkey)
                        if isinstance(val, str) and val:
                            path_candidates.append(val)
    for token in argv[1:]:
        if token.startswith(("-o", "/Fo", "/Fe")) and len(token) > 3:
            path_candidates.append(token[2:] if token.startswith("-o") else token[3:])
        elif token.lower().startswith("/out:") and len(token) > 5:
            path_candidates.append(token[5:])
        elif not token.startswith("-"):
            path_candidates.append(token)
    if any(bookkeeping_reason(candidate) is not None for candidate in path_candidates):
        return True
    has_resolved_output = isinstance(row.get("outputs"), list) and any(
        isinstance(item, Mapping) and item.get("mapping") == "exact-workspace-path"
        for item in row["outputs"]
    )
    if not has_resolved_output:
        lower_flags = {token.lower() for token in argv[1:]}
        if lower_flags & _PROBE_QUERY_FLAGS or any(
            flag.startswith(("-print-prog-name", "-print-file-name", "-print-libgcc-file-name"))
            for flag in lower_flags
        ):
            return True
    return False


def _ns_to_iso(value: Any) -> str | None:
    if isinstance(value, str) and value:
        return value
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        secs, nanos = divmod(value, 1_000_000_000)
        dt = datetime.fromtimestamp(secs, tz=timezone.utc)
        return f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{nanos // 1000:06d}Z"
    return None


def _parse_capture_envp(payload: Mapping[str, Any]) -> dict[str, str] | None:
    raw_env = payload.get("envp")
    if isinstance(raw_env, Mapping):
        return {
            str(k): str(v)
            for k, v in raw_env.items()
            if isinstance(k, str) and "\0" not in k and "\0" not in str(v)
        }
    if payload.get("envp_captured") is False:
        return None
    if isinstance(raw_env, list):
        env_map: dict[str, str] = {}
        for item in raw_env:
            if not isinstance(item, Mapping):
                continue
            name = item.get("name")
            if not isinstance(name, str) or not name or "\0" in name:
                continue
            if item.get("redacted") is True:
                env_map[name] = "<secret-redacted>"
                continue
            val = str(item.get("value") if item.get("value") is not None else "")
            if "\0" not in val:
                env_map[name] = val
        return env_map
    return None


_MAX_CAPTURE_EVENTS_BYTES = 4 * 1024 * 1024 * 1024
_MAX_CAPTURE_EVENT_LINE_BYTES = 8 * 1024 * 1024
_MAX_CAPTURE_TELEMETRY_ENTRIES = 262_144


def _wanted_capture_ordinals(rows: list[Mapping[str, Any]]) -> set[tuple[str, int]]:
    wanted: set[tuple[str, int]] = set()
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        parent_cmd_id = str(row.get("parent_command_id") or "")
        if not parent_cmd_id:
            continue
        evidence = row.get("evidence") if isinstance(row.get("evidence"), Mapping) else {}
        proc_exec_ev = evidence.get("process_exec") if isinstance(evidence.get("process_exec"), Mapping) else {}
        ordinals = (
            proc_exec_ev.get("event_ordinals")
            if isinstance(proc_exec_ev.get("event_ordinals"), list)
            else evidence.get("event_ordinals")
            if isinstance(evidence.get("event_ordinals"), list)
            else []
        )
        if ordinals and isinstance(ordinals[0], int):
            wanted.add((parent_cmd_id, int(ordinals[0])))
    return wanted


def _load_capture_telemetry(
    run_root: Path,
    build_receipt: Mapping[str, Any],
    *,
    wanted_ordinals: set[tuple[str, int]] | None = None,
) -> tuple[dict[str, Mapping[str, Any]], dict[tuple[str, int], dict[str, Any]]]:
    commands_by_id: dict[str, Mapping[str, Any]] = {}
    telemetry: dict[tuple[str, int], dict[str, Any]] = {}
    commands = build_receipt.get("commands") if isinstance(build_receipt, Mapping) else None
    if not isinstance(commands, list):
        return commands_by_id, telemetry
    resolved_run_root = run_root.resolve()
    for cmd in commands:
        if not isinstance(cmd, Mapping):
            continue
        cmd_id = str(cmd.get("command_id") or cmd.get("id") or "")
        if cmd_id:
            commands_by_id[cmd_id] = cmd
        capture = cmd.get("execution_capture")
        events_meta = capture.get("events") if isinstance(capture, Mapping) else None
        if not cmd_id or not isinstance(events_meta, Mapping) or not isinstance(events_meta.get("path"), str):
            continue
        if wanted_ordinals is not None and not any(wanted_cmd == cmd_id for wanted_cmd, _ in wanted_ordinals):
            continue
        try:
            events_path = (run_root / events_meta["path"]).resolve()
            if (
                resolved_run_root not in events_path.parents
                or not events_path.is_file()
                or events_path.is_symlink()
                or events_path.stat().st_size > _MAX_CAPTURE_EVENTS_BYTES
                or file_sha256(events_path) != events_meta.get("sha256")
            ):
                continue
            active: dict[tuple[Any, Any], int] = {}
            with events_path.open("r", encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    if len(line) > _MAX_CAPTURE_EVENT_LINE_BYTES:
                        continue
                    if '"process_exec"' not in line and '"process_exit"' not in line:
                        continue
                    ev = json.loads(line)
                    if not isinstance(ev, Mapping):
                        continue
                    ev_type = ev.get("kind") or ev.get("event")
                    payload = ev.get("payload") if isinstance(ev.get("payload"), Mapping) else ev
                    exec_ok = (
                        payload.get("result") == 0
                        if "result" in payload
                        else payload.get("ok") is True
                        if "ok" in payload
                        else True
                    )
                    if ev_type == "process_exec" and exec_ok and isinstance(ev.get("ordinal"), int):
                        ordinal = int(ev["ordinal"])
                        if wanted_ordinals is not None and (cmd_id, ordinal) not in wanted_ordinals:
                            active.pop((ev.get("pid"), ev.get("tid")), None)
                            continue
                        if wanted_ordinals is None and len(telemetry) >= _MAX_CAPTURE_TELEMETRY_ENTRIES:
                            continue
                        start_ts = _ns_to_iso(
                            ev.get("timestamp_ns") if ev.get("timestamp_ns") is not None else ev.get("timestamp")
                        )
                        telemetry[(cmd_id, ordinal)] = {
                            "start": start_ts,
                            "end": None,
                            "exit_status": None,
                            "environment": _parse_capture_envp(payload),
                        }
                        if len(active) >= _MAX_CAPTURE_TELEMETRY_ENTRIES:
                            active.pop(next(iter(active)), None)
                        active[(ev.get("pid"), ev.get("tid"))] = ordinal
                    elif ev_type == "process_exit":
                        exec_ordinal = active.pop((ev.get("pid"), ev.get("tid")), None)
                        if exec_ordinal is not None and (cmd_id, exec_ordinal) in telemetry:
                            end_ts = _ns_to_iso(
                                ev.get("timestamp_ns") if ev.get("timestamp_ns") is not None else ev.get("timestamp")
                            )
                            telemetry[(cmd_id, exec_ordinal)]["end"] = end_ts
                            telemetry[(cmd_id, exec_ordinal)]["exit_status"] = payload.get("exit_code")
        except (OSError, ValueError, json.JSONDecodeError):
            continue
    return commands_by_id, telemetry


_BINARY_MAGICS = (b"\x7fELF", b"MZ", b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                  b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
_ARCHIVE_MEMBER_SUFFIXES = (".so", ".pyd", ".dylib", ".dll", ".node")
_ARCHIVE_MEMBER_LIMIT = 4096


def _is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as stream:
            return stream.read(4).startswith(_BINARY_MAGICS)
    except OSError:
        return False


_PE_CLR_DIRECTORY = 14  # IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR


def _is_managed_pe(path: Path) -> bool:
    """A PE image with a CLR runtime header holds .NET IL, not native code to harden-check.

    Native AOT output has no CLR header and stays a family case. A truncated or malformed header is
    not proven managed, so the file is still inspected.
    """
    try:
        with path.open("rb") as stream:
            dos = stream.read(64)
            if len(dos) < 64 or not dos.startswith(b"MZ"):
                return False
            stream.seek(int.from_bytes(dos[0x3C:0x40], "little"))
            header = stream.read(24 + 240)
    except OSError:
        return False
    if len(header) < 26 or header[:4] != b"PE\0\0":
        return False
    optional = header[24:]
    magic = int.from_bytes(optional[:2], "little")
    if magic not in (0x10B, 0x20B):
        return False
    count_at, directories_at = (92, 96) if magic == 0x10B else (108, 112)
    entry = directories_at + _PE_CLR_DIRECTORY * 8
    if len(optional) < entry + 8 or int.from_bytes(optional[count_at:count_at + 4], "little") <= _PE_CLR_DIRECTORY:
        return False
    rva, size = optional[entry:entry + 4], optional[entry + 4:entry + 8]
    return int.from_bytes(rva, "little") != 0 and int.from_bytes(size, "little") != 0


def family_build_cases(language: Mapping[str, Any], run_root: Path) -> dict[str, dict[str, Any]]:
    """Accepted builds outside the C/C++ lane whose binaries need ELF/PE/Mach-O inspection.

    Linux native units and mixed units whose own build compiled ``native_components`` reach this
    job through the C/C++ lane, with their captured compile flags. That lane cannot replay a
    Windows build, so a Windows native unit is a case here, judged on its binaries alone. Every
    other successful build
    (Go and Rust executables, .NET native AOT output, prebuilt extension modules inside wheels)
    is a family case judged by its family's documented hardening expectations.
    Managed .NET assemblies (PE images with a CLR runtime header) carry IL, not native code, and
    are not family-case artifacts.
    """
    cases: dict[str, dict[str, Any]] = {}
    for receipt in language.get("receipts", ()):
        family = str(receipt.get("family") or receipt.get("source_family") or "")
        database = receipt.get("native_compile_database")
        windows = uses_windows_container(receipt)
        if receipt.get("terminal_status") in {"SKIPPED_NA", "SKIPPED_POLICY"}:
            continue
        # Products-exist question. Provenance gaps do not remove admitted binaries from inspection.
        if (not build_succeeded(receipt) or receipt.get("terminal_status") not in {
                "SUCCEEDED", "COMPLETED_WITH_GAPS"} or (not windows and (
                    family in {"", "native"} or
                    (isinstance(database, Mapping) and int(database.get("entry_count", 0)) > 0)))):
            continue
        if receipt.get("terminal_status") != "SUCCEEDED" and receipt.get("artifacts"):
            from appsec_review.jobs.job_artifact_indexing.job import _validate_receipts
            # Newly admitted partial receipts must satisfy the same manifest/custody boundary
            # as artifact indexing; rejected_artifacts are never candidate inputs.
            _validate_receipts(run_root, str(language.get("source_fingerprint", "")), [receipt])
        artifacts = []
        for item in receipt.get("artifacts", ()):
            path = (run_root / str(item.get("path", ""))).resolve()
            if run_root.resolve() not in path.parents or not path.is_file() or path.is_symlink():
                continue
            if (_is_binary(path) and not _is_managed_pe(path)) or str(item.get("kind")) == "wheel":
                artifacts.append({key: item[key] for key in ("path", "sha256", "size_bytes", "kind")
                                  if key in item})
        if artifacts:
            case_id = f"family-{receipt['build_unit_id']}"
            cases[case_id] = {"terminal_status": receipt["terminal_status"], "source": "language-build",
                              "family": family or "native", "build_unit_id": receipt["build_unit_id"],
                              "root": receipt.get("root"), "artifacts": artifacts,
                              "build_configuration": recorded_build_configuration(receipt),
                              "gaps": [gap_text(gap) for gap in receipt.get("gaps", ())],
                              "image_id": str(receipt.get("image", {}).get("image_id", "unknown"))}
    return cases


def _admit_family_cases(cases: dict[str, dict[str, Any]], catalogs: Mapping[str, Any],
                        language: Mapping[str, Any], run_root: Path) -> list[str]:
    """Add the family cases, replacing the C/C++ lane's unfinished case for the same Windows unit."""
    family_cases = family_build_cases(language, run_root)
    inspected = {str(case["build_unit_id"]) for case in family_cases.values()}
    gaps = []
    for receipt in language.get("receipts", ()):
        if not uses_windows_container(receipt) or receipt.get("terminal_status") in {"SKIPPED_NA", "SKIPPED_POLICY"}:
            continue
        unit_id = str(receipt["build_unit_id"])
        if unit_id not in inspected:
            if build_succeeded(receipt) and str(receipt.get("family") or "native") == "native":
                gaps.append(f"{unit_id}: the Windows build succeeded but no binary was available to inspect")
            continue
        family_case = family_cases[f"family-{unit_id}"]
        for case_id, catalog in catalogs.items():
            mapping = catalog.get("mapping")
            project_id = mapping.get("project_id") if isinstance(mapping, Mapping) else None
            if unit_id not in {case_id, catalog.get("project_key"), project_id}:
                continue
            if cases.get(case_id, {}).get("terminal_status") in {None, "SUCCEEDED", "NOT_APPLICABLE"}:
                continue
            family_case["gaps"] = list(dict.fromkeys(
                [*family_case["gaps"], *(gap_text(gap) for gap in cases.pop(case_id)["gaps"])]))
    cases.update(family_cases)
    return gaps


def _family_provenance(unit: UnitContext, case_id: str, catalog: Mapping[str, Any]) -> dict[str, Any]:
    """Artifacts of a family build: verified receipt binaries plus binary members of wheels."""
    artifacts, gaps = [], [gap_text(gap) for gap in catalog.get("gaps", ())]
    for item in catalog.get("artifacts", ()):
        path = (unit.job.run_root / str(item["path"])).resolve()
        if (unit.job.run_root.resolve() not in path.parents or not path.is_file() or path.is_symlink() or
                file_sha256(path) != item.get("sha256")):
            gaps.append(f"accepted build artifact identity changed: {PurePosixPath(str(item['path'])).name}")
            continue
        if item.get("kind") != "wheel":
            artifacts.append({"path": PurePosixPath(str(item["path"])).name, "kind": item.get("kind"),
                              "sha256": item["sha256"], "size_bytes": path.stat().st_size,
                              "artifact_id": hashlib.sha256(canonical_json({
                                  "case": case_id, "path": item["path"], "sha256": item["sha256"]})).hexdigest(),
                              "run_path": path.relative_to(unit.job.run_root).as_posix()})
            continue
        try:
            with zipfile.ZipFile(path) as archive:
                members = [info for info in archive.infolist()
                           if not info.is_dir() and info.filename.lower().endswith(_ARCHIVE_MEMBER_SUFFIXES)]
                if len(members) > _ARCHIVE_MEMBER_LIMIT:
                    gaps.append(f"{path.name}: binary member bound reached; later members were not inspected")
                for ordinal, info in enumerate(members[:_ARCHIVE_MEMBER_LIMIT]):
                    if info.file_size > 512 * 1024 * 1024:
                        gaps.append(f"{path.name}: member exceeds the inspection byte bound")
                        continue
                    target = unit.unit_root / "archive-members" / item["sha256"][:16] / f"{ordinal:04d}.bin"
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with archive.open(info) as source, target.open("wb") as sink:
                        shutil.copyfileobj(source, sink)
                    digest = file_sha256(target)
                    artifacts.append({"path": PurePosixPath(info.filename).name, "kind": "archive-member",
                                      "sha256": digest, "size_bytes": target.stat().st_size,
                                      "archive": {"path": item["path"], "sha256": item["sha256"],
                                                  "member": info.filename[:4096]},
                                      "artifact_id": hashlib.sha256(canonical_json({
                                          "case": case_id, "archive": item["sha256"],
                                          "member": info.filename, "sha256": digest})).hexdigest(),
                                      "run_path": target.relative_to(unit.job.run_root).as_posix()})
        except ARCHIVE_ERRORS as exc:
            blame_archive(exc)
            gaps.append(f"{path.name}: package archive could not be inspected ({type(exc).__name__})")
    document = {"schema": PROVENANCE_SCHEMA, "case_id": _display(case_id), "family": catalog["family"],
                "actions": [], "artifacts": artifacts, "relationships_exact": False,
                "relationship_count": 0,
                "action_source": ("compile commands were not replayed; binaries are judged on their own headers"
                                  if catalog["family"] == "native" else
                                  "no captured C/C++ compiles; family hardening expectations apply"),
                "gaps": list(dict.fromkeys(gaps))}
    artifact = _artifact(unit.job.run_root, _case_doc_path(unit, case_id, "build-command-provenance.json"), document)
    unit.job.events.write("BUILD_COMMAND_PROVENANCE_CAPTURED", case_id=_display(case_id),
                          action_count=0, artifact_count=len(artifacts), gap_count=len(document["gaps"]))
    return {**document, "artifact": artifact,
            "terminal_status": "COMPLETED_WITH_GAPS" if document["gaps"] else "SUCCEEDED"}


def _case_catalog(unit: UnitContext, case_id: str) -> Mapping[str, Any]:
    cases = unit.output("load.accepted_cpp_build")["cases"]
    value = cases.get(case_id)
    if not isinstance(value, Mapping):
        raise ValueError(f"accepted C++ catalog is unavailable for {case_id}")
    return value


def _build_configuration(catalog: Mapping[str, Any]) -> str:
    return str(catalog.get("build_configuration") or recorded_build_configuration(catalog.get("build_receipt")))


def _validate_config(context, _result) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("post-build security topology does not match central configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"post-build security task order mismatch: {step}")
    settings = context.config.settings
    model = settings.get("model")
    required = {"enabled", "provider", "model", "reasoning", "max_input_tokens",
                "max_output_tokens", "timeout_seconds", "retries"}
    if not isinstance(model, Mapping) or not required <= set(model):
        raise ValueError("post-build model settings are incomplete")
    if type(model["enabled"]) is not bool:
        raise ValueError("post-build model enabled setting must be boolean")
    for key in ("max_input_tokens", "max_output_tokens", "timeout_seconds"):
        if type(model[key]) is not int or model[key] < 1:
            raise ValueError(f"post-build model bound is invalid: {key}")
    if type(model["retries"]) is not int or not 0 <= model["retries"] <= 5:
        raise ValueError("post-build model retries must be between zero and five")
    parse_post_build_bounds(settings.get("bounds"))


def _safe_inference_json_bytes(budget_bytes: int) -> int:
    if budget_bytes < 12_288:
        return max(0, budget_bytes)
    return min((budget_bytes * 5) // 16, 1_000_000)


def _resolve_producing_action(
    producers: list[dict[str, Any]],
    *,
    ordered_capture: bool,
    action_exec_keys: Mapping[str, tuple[str, int | None]] | None = None,
) -> dict[str, Any] | None:
    if not producers:
        return None
    if len(producers) == 1:
        return producers[0]
    if ordered_capture:
        candidates = [item for item in producers if item.get("exit_status") in {None, 0}] or producers
        if len(candidates) >= 2 and action_exec_keys is not None:
            prev_key = action_exec_keys.get(str(candidates[-2].get("build_action_id")), ("", None))
            last_key = action_exec_keys.get(str(candidates[-1].get("build_action_id")), ("", None))
            if prev_key[0] and prev_key[1] is not None and prev_key == last_key:
                return None
        return candidates[-1]
    if len({(item.get("argv_sha256"), item.get("working_directory")) for item in producers}) == 1:
        return producers[-1]
    if (
        all(isinstance(item.get("start"), str) and item["start"] for item in producers)
        and len({str(item["start"]) for item in producers}) == len(producers)
    ):
        return sorted(producers, key=lambda item: str(item["start"]))[-1]
    return None


def _project_inference_artifact(value: Mapping[str, Any]) -> dict[str, Any]:
    entry: dict[str, Any] = {}
    for key in (
        "artifact_id", "sha256", "format", "kind", "architecture", "bits",
        "headers", "imports", "exports", "interpreter", "rpath", "runpath",
        "dependencies", "archive_members", "build_id", "debug", "hardening",
        "peelf_binary_dissection", "gaps",
    ):
        val = value.get(key)
        if key == "peelf_binary_dissection" and val is None:
            continue
        entry[key] = val
    sym = value.get("symbols")
    if isinstance(sym, Mapping):
        entry["symbols"] = {
            key: sym.get(key) for key in ("present", "stripped") if key in sym
        }
    elif sym is not None:
        entry["symbols"] = sym
    return entry


def _compact_inference_request(request: Mapping[str, Any], budget_bytes: int) -> tuple[dict[str, Any], bytes]:
    target_bytes = _safe_inference_json_bytes(budget_bytes)
    orig_topology = request.get("topology") if isinstance(request.get("topology"), Mapping) else {}
    orig_compacted = bool(orig_topology.get("compacted"))
    raw_encoded = canonical_json(request)
    if len(raw_encoded) <= target_bytes:
        if "compacted" not in orig_topology:
            uncompacted_doc = {
                **request,
                "topology": {**orig_topology, "compacted": False},
            }
            uncompacted_enc = canonical_json(uncompacted_doc)
            if len(uncompacted_enc) <= target_bytes:
                return uncompacted_doc, uncompacted_enc
        return dict(request), raw_encoded

    raw_actions = list(request.get("actions", ()))
    raw_artifacts = list(request.get("artifacts", ()))
    raw_checks = list(request.get("deterministic_results", ()))
    raw_gaps = list(request.get("coverage_gaps", ()))
    orig_raw_actions = int(orig_topology.get("raw_actions", len(raw_actions)))
    orig_raw_artifacts = int(orig_topology.get("raw_artifacts", len(raw_artifacts)))
    orig_raw_checks = int(orig_topology.get("raw_deterministic_results", len(raw_checks)))
    orig_raw_gaps = int(orig_topology.get("raw_coverage_gaps", len(raw_gaps)))

    checks: list[dict[str, Any]] = []
    check_details_omitted = False
    for c in raw_checks:
        if c.get("status") == "NOT_APPLICABLE":
            continue
        ev = list(c.get("evidence") or ())
        if len(ev) > 4:
            check_details_omitted = True
        checks.append({"check_id": c.get("check_id"), "scope": c.get("scope"),
                       "status": c.get("status"), "evidence": ev[:4]})
    applicable_check_count = len(checks)
    orig_raw_applicable_checks = int(
        orig_topology.get("raw_applicable_deterministic_results", applicable_check_count)
    )
    priority = {"FAIL": 0, "UNKNOWN": 1, "PASS": 2}
    checks.sort(key=lambda c: (priority.get(str(c.get("status")), 3), str(c.get("check_id")), str(c.get("scope"))))
    fail_checks = [c for c in checks if c.get("status") in {"FAIL", "UNKNOWN"}]

    low_level_tables_omitted = False
    full_import_records: list[dict[str, Any]] = []
    artifact_tables_omitted = False
    compact_records: list[dict[str, Any]] = []
    for item in raw_artifacts:
        for dropped in ("headers", "sections", "relocations", "archive_members", "symbols"):
            if item.get(dropped):
                low_level_tables_omitted = True
                artifact_tables_omitted = True
        base_entry = {key: item.get(key) for key in (
            "artifact_id", "sha256", "format", "kind", "architecture", "bits",
            "interpreter", "rpath", "runpath", "dependencies", "build_id",
            "debug", "hardening", "peelf_binary_dissection", "gaps",
        ) if item.get(key) is not None}
        full_entry = dict(base_entry)
        for extra in ("imports", "exports"):
            vals = item.get(extra)
            if isinstance(vals, list) and vals:
                full_entry[extra] = vals
        full_import_records.append(full_entry)

        entry = dict(base_entry)
        if item.get("kind") != "object":
            for extra in ("imports", "exports"):
                vals = item.get(extra)
                if isinstance(vals, list) and vals:
                    if len(vals) > 32:
                        artifact_tables_omitted = True
                    entry[extra] = vals[:32]
        else:
            if item.get("imports") or item.get("exports"):
                artifact_tables_omitted = True
        compact_records.append(entry)

    classified = [a for a in raw_actions if a.get("classification") not in {None, "unknown", "codegen"}]
    chosen_actions = classified if classified else raw_actions
    chosen_ranks = action_priority_ranks(chosen_actions)
    chosen_actions = [
        item for _, item in sorted(
            enumerate(chosen_actions),
            key=lambda pair: chosen_ranks[pair[0]],
        )
    ]
    action_details_omitted = len(chosen_actions) < len(raw_actions)
    compact_actions: list[dict[str, Any]] = []
    for act in chosen_actions:
        tc = act.get("toolchain") if isinstance(act.get("toolchain"), Mapping) else {}
        if any(act.get(k) for k in ("declared_inputs", "discovered_inputs", "input_artifact_ids", "output_hashes")):
            action_details_omitted = True
        raw_argv = list(act.get("argv") or ())
        raw_outputs = list(act.get("outputs") or act.get("resolved_outputs") or ())
        if len(raw_argv) > 32 or len(raw_outputs) > 8:
            action_details_omitted = True
        entry = {
            "build_action_id": act.get("build_action_id"),
            "classification": act.get("classification"),
            "toolchain": {"executable": tc.get("executable")} if tc.get("executable") else {},
            "argv": raw_argv[:32],
            "outputs": raw_outputs[:8],
        }
        if act.get("compile_unit_id"):
            entry["compile_unit_id"] = act["compile_unit_id"]
        if act.get("linked_artifact_ids"):
            linked = list(act["linked_artifact_ids"])
            if len(linked) > 16:
                action_details_omitted = True
            entry["linked_artifact_ids"] = linked[:16]
        compact_actions.append(entry)

    base = dict(request)

    def _assemble(
        acts: list[dict[str, Any]],
        arts: list[dict[str, Any]],
        chks: list[dict[str, Any]],
        c_gaps: list[Any],
        *,
        tables_dropped: bool | None = None,
        actions_dropped: bool | None = None,
        extra_tables_omitted: bool = False,
    ) -> tuple[dict[str, Any], bytes]:
        eff_tables_omitted = bool(
            (artifact_tables_omitted if tables_dropped is None else tables_dropped)
            or extra_tables_omitted
        )
        eff_actions_omitted = bool(
            action_details_omitted if actions_dropped is None else actions_dropped
        )
        was_compacted = bool(
            orig_compacted
            or eff_tables_omitted
            or eff_actions_omitted
            or check_details_omitted
            or len(acts) < orig_raw_actions
            or len(arts) < orig_raw_artifacts
            or len(chks) < orig_raw_applicable_checks
            or len(c_gaps) < orig_raw_gaps
        )
        topology: dict[str, Any] = {
            "actions": len(acts),
            "artifacts": len(arts),
            "compacted": was_compacted,
            "raw_actions": orig_raw_actions,
            "submitted_actions": len(acts),
            "raw_artifacts": orig_raw_artifacts,
            "submitted_artifacts": len(arts),
            "raw_deterministic_results": orig_raw_checks,
            "raw_applicable_deterministic_results": orig_raw_applicable_checks,
            "submitted_deterministic_results": len(chks),
            "raw_coverage_gaps": orig_raw_gaps,
            "submitted_coverage_gaps": len(c_gaps),
            "artifact_tables_omitted": eff_tables_omitted,
            "action_details_omitted": eff_actions_omitted,
        }
        doc = {
            **base,
            "topology": topology,
            "actions": acts,
            "artifacts": arts,
            "deterministic_results": chks,
            "coverage_gaps": c_gaps,
        }
        return doc, canonical_json(doc)

    def _bsearch_checks(
        acts: list[dict[str, Any]],
        arts: list[dict[str, Any]],
        pool: list[dict[str, Any]],
        c_gaps: list[Any],
        *,
        extra_tables_omitted: bool = False,
    ) -> tuple[dict[str, Any], bytes, int]:
        best_doc, best_enc = _assemble(acts, arts, [], c_gaps, extra_tables_omitted=extra_tables_omitted)
        if len(best_enc) > target_bytes:
            return best_doc, best_enc, -1
        lo, hi = 0, len(pool)
        best_mid = 0
        while lo <= hi:
            mid = (lo + hi) // 2
            cand_doc, cand_enc = _assemble(acts, arts, pool[:mid], c_gaps, extra_tables_omitted=extra_tables_omitted)
            if len(cand_enc) <= target_bytes:
                best_doc, best_enc, best_mid = cand_doc, cand_enc, mid
                lo = mid + 1
            else:
                hi = mid - 1
        return best_doc, best_enc, best_mid

    # Tier 0: filter NOT_APPLICABLE checks while preserving full actions, artifacts, and gaps.
    tier0_doc, tier0_enc = _assemble(
        raw_actions, raw_artifacts, checks, raw_gaps, tables_dropped=False, actions_dropped=False,
    )
    if len(tier0_enc) <= target_bytes:
        return tier0_doc, tier0_enc

    # Tier 1a: drop low-level ELF section/symbol tables while keeping full imports/exports and full action details.
    gaps_40 = raw_gaps[:40]
    tier1a_doc, tier1a_enc = _assemble(
        raw_actions, full_import_records, checks, gaps_40,
        tables_dropped=low_level_tables_omitted, actions_dropped=False,
    )
    if len(tier1a_enc) <= target_bytes:
        return tier1a_doc, tier1a_enc

    # Tier 1b: full compact actions, full compact artifacts, all applicable checks, bounded gaps.
    tier1_doc, tier1_enc = _assemble(compact_actions, compact_records, checks, gaps_40)
    if len(tier1_enc) <= target_bytes:
        return tier1_doc, tier1_enc

    required_fail_count = min(len(fail_checks), 64)

    # Tier 2: binary-search deterministic checks while keeping all classified actions & compact artifacts.
    tier2_doc, tier2_enc, tier2_mid = _bsearch_checks(compact_actions, compact_records, checks, gaps_40)
    if tier2_mid >= required_fail_count and len(tier2_enc) <= target_bytes:
        return tier2_doc, tier2_enc

    # Tier 3: trim actions to [:24] and gaps to [:24], then binary-search deterministic checks.
    acts_24 = compact_actions[:24]
    gaps_24 = raw_gaps[:24]
    tier3_doc, tier3_enc, tier3_mid = _bsearch_checks(acts_24, compact_records, checks, gaps_24)
    if tier3_mid >= required_fail_count and len(tier3_enc) <= target_bytes:
        return tier3_doc, tier3_enc

    # Tier 4: slim per-artifact loader lists and prioritize linked/failing binaries over .o objects,
    # re-verifying encoded bytes after attaching fail_checks[:64].
    fail_scopes = {str(c.get("scope")) for c in fail_checks[:64] if c.get("scope")}
    indexed_raw = list(enumerate(raw_artifacts))
    indexed_raw.sort(key=lambda pair: (
        0 if (str(pair[1].get("artifact_id")) in fail_scopes or str(pair[1].get("sha256")) in fail_scopes) else 1,
        0 if pair[1].get("kind") != "object" else 1,
        pair[0],
    ))
    slim_records: list[dict[str, Any]] = []
    slim_dropped_any = bool(base.pop("peelf_binary_dissection", None))
    for _, item in indexed_raw:
        if any(item.get(k) for k in ("rpath", "runpath", "dependencies", "imports", "exports", "peelf_binary_dissection", "gaps")):
            slim_dropped_any = True
        slim_records.append({key: item.get(key) for key in (
            "artifact_id", "sha256", "format", "kind", "architecture", "bits",
            "interpreter", "build_id", "debug", "hardening",
        ) if item.get(key) is not None})

    kept_fails = fail_checks[:64]
    gaps_16 = raw_gaps[:16]
    lo, hi = 0, len(slim_records)
    best_art_doc: dict[str, Any] | None = None
    best_art_enc: bytes | None = None
    while lo <= hi:
        mid = (lo + hi) // 2
        cand_doc, cand_enc = _assemble(
            acts_24, slim_records[:mid], kept_fails, gaps_16, extra_tables_omitted=slim_dropped_any,
        )
        if len(cand_enc) <= target_bytes:
            best_art_doc, best_art_enc = cand_doc, cand_enc
            lo = mid + 1
        else:
            hi = mid - 1
    if best_art_doc is not None and best_art_enc is not None:
        return best_art_doc, best_art_enc

    # Tier 5: extreme budget floor — trim actions/gaps and binary-search fail_checks to guarantee <= target_bytes.
    for act_cap, gap_cap in ((8, 8), (0, 0)):
        doc, enc, mid = _bsearch_checks(
            compact_actions[:act_cap], [], kept_fails, raw_gaps[:gap_cap],
            extra_tables_omitted=bool(slim_dropped_any or raw_artifacts),
        )
        if mid >= 0 and len(enc) <= target_bytes:
            return doc, enc

    fallback_doc, fallback_enc = _assemble(
        [], [], [], [], extra_tables_omitted=bool(slim_dropped_any or raw_artifacts),
    )
    return fallback_doc, fallback_enc


def _compaction_gap_details(
    compacted: Mapping[str, Any], *, unit_id: str, scope_id: str,
) -> dict[str, Any] | None:
    topology = compacted.get("topology")
    if not isinstance(topology, Mapping) or not topology.get("compacted"):
        return None
    parts: list[str] = []
    if topology.get("submitted_actions") != topology.get("raw_actions"):
        parts.append(f"actions={topology['submitted_actions']}/{topology['raw_actions']}")
    if topology.get("submitted_artifacts") != topology.get("raw_artifacts"):
        parts.append(f"artifacts={topology['submitted_artifacts']}/{topology['raw_artifacts']}")
    if topology.get("artifact_tables_omitted"):
        parts.append("artifact_tables=omitted")
    if topology.get("action_details_omitted"):
        parts.append("action_details=omitted")
    raw_applicable = topology.get(
        "raw_applicable_deterministic_results",
        topology.get("raw_deterministic_results"),
    )
    if topology.get("submitted_deterministic_results") != raw_applicable:
        parts.append(
            f"deterministic_results={topology['submitted_deterministic_results']}/"
            f"{topology['raw_deterministic_results']}"
        )
    if topology.get("submitted_coverage_gaps") != topology.get("raw_coverage_gaps"):
        parts.append(f"coverage_gaps={topology['submitted_coverage_gaps']}/{topology['raw_coverage_gaps']}")
    detail = ", ".join(parts) if parts else "fields_omitted"
    message = f"build-security inference request was compacted to fit input budget ({detail})"
    return {
        "message": message,
        "producer_gap": producer_gap(GapCode.TRUNCATED, message, unit_id=unit_id, scope_id=scope_id),
        "topology": dict(topology),
    }


def build_job(
    *,
    infer: Infer | None = None,
    executor_factory: DissectionExecutorFactory | None = None,
) -> Job:
    def load(unit: UnitContext) -> Mapping[str, Any]:
        accepted = load_accepted_cpp(unit.job.run_root)
        if accepted["handoff"].get("source_fingerprint") != unit.job.source_fingerprint:
            raise ValueError("post-build target snapshot differs from accepted build")
        cases = {}
        catalogs = accepted["result"].get("outputs", {}).get("catalog.projects", {}).get("projects", {})
        for case_id, catalog in catalogs.items():
            status = catalog.get("terminal_status")
            receipt_status = (
                catalog["build_receipt"].get("terminal_status")
                if isinstance(catalog.get("build_receipt"), Mapping)
                else None
            )
            if status in {"SKIPPED_NA", "SKIPPED_POLICY"} or receipt_status in {"SKIPPED_NA", "SKIPPED_POLICY"}:
                continue
            if status in {"SUCCEEDED", "NOT_APPLICABLE"}:
                cases[case_id] = dict(catalog)
            else:
                cases[case_id] = {"terminal_status": status or "UNAVAILABLE",
                                  "gaps": list(catalog.get("gaps", ())) or ["accepted build catalog is unavailable"]}
        # Every other family's accepted binaries (Go, Rust, .NET AOT, wheel extension members).
        # The C/C++ lane is downstream of job_language_build, so its accepted handoff exists in a
        # real run; read it through its own integrity-checked pointer.
        load_gaps: list[str] = []
        if (resolve_artifact_inputs(unit.job.run_root, replace(LANGUAGE_BUILD_RECEIPTS, optional=True))
                or accepted_handoff(unit.job.run_root, "job_language_build") is not None):
            language = load_accepted_language_build(unit.job.run_root)
            load_gaps.extend(_admit_family_cases(cases, catalogs, language, unit.job.run_root))
            load_gaps.extend(gap_text(gap) for gap in language.get("gaps", ()))
            load_gaps.extend(
                gap_text(gap)
                for receipt in language.get("receipts", ())
                if receipt.get("terminal_status") not in {"SKIPPED_NA", "SKIPPED_POLICY"}
                for gap in receipt.get("gaps", ())
            )
        else:
            load_gaps.append("accepted language-build handoff is unavailable; non-native family binaries "
                             "were not inspected")
        unit.job.events.write("BUILD_SECURITY_ACCEPTED_BUILD_LOADED",
                              upstream_handoff_sha256=accepted["handoff_sha256"], case_count=len(cases))
        return {"schema": SCHEMA, "cases": cases, "upstream_handoff_sha256": accepted["handoff_sha256"],
                "upstream_manifest": accepted["manifest"], "gaps": load_gaps,
                "terminal_status": "COMPLETED_WITH_GAPS" if load_gaps else "SUCCEEDED"}

    def aggregate(factory, *, prepare=None):
        def handler(unit: UnitContext) -> Mapping[str, Any]:
            sorted_cases = sorted(unit.output("load.accepted_cpp_build")["cases"])
            if not sorted_cases:
                return {"projects": {}, "project_count": 0, "gaps": [],
                        "terminal_status": "NOT_APPLICABLE"}
            shared = prepare(unit, sorted_cases) if prepare is not None else None
            step_workers = _configured_step_workers(unit)
            case_workers = min(step_workers, len(sorted_cases))
            projects: dict[str, Mapping[str, Any]] = {}
            if len(sorted_cases) <= 1 or case_workers <= 1:
                for case_id in sorted_cases:
                    project_root = unit.unit_root / ("p-" + hashlib.sha256(case_id.encode()).hexdigest()[:12])
                    project_root.mkdir(parents=True, exist_ok=True)
                    child = UnitContext(unit.job, unit.unit_id, unit.step_id, case_id,
                                        project_root, unit.outputs)
                    fn = factory(case_id, shared) if prepare is not None else factory(case_id)
                    projects[case_id] = fn(child)
            else:
                def _run_case(case_id: str) -> tuple[str, Mapping[str, Any], _BufferedJobView]:
                    project_root = unit.unit_root / ("p-" + hashlib.sha256(case_id.encode()).hexdigest()[:12])
                    project_root.mkdir(parents=True, exist_ok=True)
                    buffered_job = _BufferedJobView(unit.job)
                    child = UnitContext(buffered_job, unit.unit_id, unit.step_id, case_id,
                                        project_root, unit.outputs)
                    fn = factory(case_id, shared) if prepare is not None else factory(case_id)
                    return case_id, fn(child), buffered_job

                with PublicationThreadPoolExecutor(
                    max_workers=case_workers,
                    thread_name_prefix=f"postbuild-{unit.step_id}",
                ) as pool:
                    outcomes = _await_ordered_futures([pool.submit(_run_case, cid) for cid in sorted_cases])
                for case_id, value, buffered_job in outcomes:
                    for event_name, fields in buffered_job.events.entries:
                        unit.job.events.write(event_name, **fields)
                    for gap, inst, uid in buffered_job.gaps:
                        if hasattr(unit.job, "record_gap"):
                            unit.job.record_gap(gap, instance=inst, unit_id=uid)
                    projects[case_id] = value
            gaps = [gap for value in projects.values() for gap in value.get("gaps", ())]
            return {"projects": projects, "project_count": len(projects), "gaps": gaps,
                    "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}
        return handler

    def provenance(case_id: str):
        def handler(unit: UnitContext) -> Mapping[str, Any]:
            catalog = _case_catalog(unit, case_id)
            if catalog.get("source") == "language-build":
                return _family_provenance(unit, case_id, catalog)
            if catalog.get("terminal_status") == "NOT_APPLICABLE":
                document = {"schema": PROVENANCE_SCHEMA, "case_id": _display(case_id),
                            "actions": [], "artifacts": [], "relationships_exact": False, "gaps": []}
                return {**document, "artifact": _artifact(unit.job.run_root,
                        _case_doc_path(unit, case_id, "build-command-provenance.json"), document),
                        "terminal_status": "NOT_APPLICABLE"}
            if catalog.get("terminal_status") != "SUCCEEDED":
                gaps = list(catalog.get("gaps", ())) or ["accepted build catalog is unavailable"]
                # A build that did not succeed upstream still publishes its (empty) provenance
                # document: later stages bind every stage output by its artifact hash.
                document = {"schema": PROVENANCE_SCHEMA, "case_id": _display(case_id),
                            "actions": [], "artifacts": [], "relationships_exact": False, "gaps": gaps}
                return {**document, "artifact": _artifact(unit.job.run_root,
                        _case_doc_path(unit, case_id, "build-command-provenance.json"), document),
                        "terminal_status": "COMPLETED_WITH_GAPS"}
            root = _case_root(unit, case_id)
            rows, gaps, generic_protected = [], [], None
            build_receipt = catalog.get("build_receipt", {})
            if isinstance(build_receipt, Mapping) and isinstance(
                    build_receipt.get("protected_compile_commands"), Mapping):
                try:
                    generic_protected = dict(build_receipt["protected_compile_commands"])
                    protected_document = _read_json_artifact(unit.job.run_root, generic_protected)
                    if (protected_document.get("schema") != "appsec-review/protected-compile-commands/1" or
                            not isinstance(protected_document.get("rows"), list)):
                        raise ValueError("generic build command provenance schema is unsupported")
                    rows.extend(protected_document["rows"])
                except (OSError, ValueError, json.JSONDecodeError) as exc:
                    gaps.append(f"generic build action provenance unavailable: {type(exc).__name__}")
                    generic_protected = None
            if generic_protected is None:
                try:
                    rows.extend(_raw_rows(root))
                except (OSError, ValueError, json.JSONDecodeError) as exc:
                    gaps.append(f"compile action provenance unavailable: {type(exc).__name__}")
                links = _link_rows(root)
                rows.extend(links)
                if not links:
                    gaps.append("exact linker/archiver provenance was not emitted by this build system")
            protected = unit.unit_root / "protected-commands"
            if generic_protected is None:
                protected.mkdir(parents=True, exist_ok=True)
            action_entries: list[tuple[dict[str, Any], str, bool]] = []
            action_exec_keys: dict[str, tuple[str, int | None]] = {}
            missing_action_env = False
            mapping = catalog.get("mapping", {})
            profile = str(catalog.get("profile") or mapping.get("build_system") or "unknown")
            build_execution = build_receipt if isinstance(build_receipt, Mapping) else {}
            commands_by_id, capture_telemetry = (
                _load_capture_telemetry(
                    unit.job.run_root,
                    build_execution,
                    wanted_ordinals=_wanted_capture_ordinals(rows),
                )
                if generic_protected is not None
                else ({}, {})
            )
            execution_identity = build_execution.get("execution") if isinstance(build_execution, Mapping) else None
            try:
                execution = (_read_json_artifact(unit.job.run_root, execution_identity)
                             if isinstance(execution_identity, Mapping) else {})
            except (OSError, ValueError, json.JSONDecodeError):
                execution = {}
                gaps.append("accepted build execution receipt is unavailable")
            roots = {str(root): f"<run>/data/cpp/projects/{case_id}",
                     str(root / "source"): str(mapping.get("root", case_id))}
            if isinstance(build_execution.get("workspace"), str) and build_execution["workspace"]:
                recipe = build_execution.get("recipe", {}) if isinstance(build_execution.get("recipe"), Mapping) else {}
                build_rel = recipe.get("build_dir", mapping.get("build_dir", "build"))
                if isinstance(build_rel, str) and build_rel and not PurePosixPath(build_rel).is_absolute() and ".." not in PurePosixPath(build_rel).parts:
                    roots[posixpath.normpath(posixpath.join("/workspace", build_rel))] = f"<run>/data/cpp/projects/{case_id}/build"
                source_label = str(mapping.get("root", case_id))
                if source_label in {"", "."}:
                    source_label = f"<run>/data/cpp/projects/{case_id}/source"
                roots["/workspace"] = source_label
            image_meta = build_execution.get("image", {}) if isinstance(build_execution.get("image"), Mapping) else {}
            for index, row in enumerate(rows):
                argv = _argv(row)
                if not argv:
                    gaps.append(f"build action {index} had no parseable argv")
                    continue
                if generic_protected is not None and _skip_protected_capture_row(row, argv):
                    continue
                raw_directory = row.get("directory") if row.get("directory") is not None else row.get("working_directory")
                action_id = hashlib.sha256(canonical_json({"case": case_id, "index": index, "argv": argv,
                                                          "directory": raw_directory})).hexdigest()
                exact_argv = isinstance(row.get("argv"), list) or isinstance(row.get("arguments"), list)
                if generic_protected is not None:
                    protected_artifact = generic_protected
                    protected_value = {"argv_source": "generic-build-protected-argv"}
                else:
                    protected_path = protected / f"{action_id[:24]}.json"
                    protected_value = {"schema": "appsec-review/protected-build-command/1", "argv": argv,
                                       "argv_source": "arguments" if exact_argv else "parsed-command",
                                       "original_command": (None if exact_argv else str(row.get("command", ""))),
                                       "directory": raw_directory, "origin": row.get("origin"),
                                       "environment": {}, "access": "run-owned-protected"}
                    protected_artifact = _artifact(unit.job.run_root, protected_path, protected_value)
                    protected_path.chmod(0o600)
                evidence = row.get("evidence") if isinstance(row.get("evidence"), Mapping) else {}
                tool_call = evidence.get("tool_call") if isinstance(evidence.get("tool_call"), Mapping) else {}
                has_tool_call = bool(tool_call)
                parent_cmd_id = str(row.get("parent_command_id") or "")
                proc_exec_ev = evidence.get("process_exec") if isinstance(evidence.get("process_exec"), Mapping) else {}
                ordinals = (
                    proc_exec_ev.get("event_ordinals")
                    if isinstance(proc_exec_ev.get("event_ordinals"), list)
                    else evidence.get("event_ordinals")
                    if isinstance(evidence.get("event_ordinals"), list)
                    else []
                )
                exec_telemetry = (
                    capture_telemetry.get((parent_cmd_id, int(ordinals[0])))
                    if parent_cmd_id and ordinals and isinstance(ordinals[0], int)
                    else None
                )
                row_start = (
                    row.get("start")
                    if row.get("start") is not None
                    else (exec_telemetry or {}).get("start") or tool_call.get("started_at")
                )
                row_end = (
                    row.get("end")
                    if row.get("end") is not None
                    else (exec_telemetry or {}).get("end") or tool_call.get("completed_at")
                )
                row_exit = (
                    row.get("exit_status")
                    if row.get("exit_status") is not None
                    else (
                        exec_telemetry["exit_status"]
                        if exec_telemetry and exec_telemetry.get("exit_status") is not None
                        else tool_call.get("exit_code")
                    )
                )
                has_action_timing = row_start is not None and row_end is not None and row_exit is not None
                parent_cmd = commands_by_id.get(parent_cmd_id, {})
                fallback_start = parent_cmd.get("started_at") or build_execution.get("started_at") or execution.get("started_at")
                fallback_end = parent_cmd.get("completed_at") or build_execution.get("completed_at") or execution.get("completed_at")
                fallback_exit = (
                    parent_cmd["exit_code"]
                    if "exit_code" in parent_cmd and parent_cmd.get("exit_code") is not None
                    else execution.get("exit_code")
                )
                action_env = (
                    row.get("environment")
                    if isinstance(row.get("environment"), Mapping)
                    else (exec_telemetry or {}).get("environment")
                )
                if action_env is None:
                    missing_action_env = True
                timed_row = {
                    **dict(row),
                    "directory": raw_directory,
                    "start": row_start if row_start is not None else fallback_start,
                    "end": row_end if row_end is not None else fallback_end,
                    "exit_status": row_exit if row_exit is not None else fallback_exit,
                    "arguments": argv,
                }
                normalized = normalize_action(timed_row, action_id=action_id, run_id=_job_run_id(unit.job),
                    target_snapshot=unit.job.source_fingerprint,
                    project=str(mapping.get("root", case_id)),
                    build_root=f"data/cpp/projects/{case_id}/build", configuration=_build_configuration(catalog),
                    producer={"job": "job_language_build", "task": "execute.native"},
                    toolchain={"executable": PurePosixPath(argv[0].replace("\\", "/")).name,
                               "tool_id": "generic-native-build",
                               "tool_version": str(image_meta.get("image_tag", "unknown")),
                               "image_id": str(catalog.get("image_id") or image_meta.get("image_id") or execution.get("image_id", "unknown")),
                               "image_digest": str(execution.get("image_digest") or image_meta.get("image_digest") or catalog.get("image_id", "unknown"))},
                    protected_artifact=protected_artifact,
                    environment=action_env,
                    roots=roots)
                normalized["timing_granularity"] = "action" if has_action_timing else "build-invocation"
                normalized["argv_source"] = protected_value["argv_source"]
                if not exact_argv:
                    gaps.append(f"exact argv unavailable for command-only action {action_id}; protected command text was retained")
                if not has_action_timing:
                    gaps.append(f"per-action timing/exit status unavailable for {action_id}")
                if normalized["classification"] == "unknown":
                    gaps.append(f"compiler/tool identity could not be classified for {action_id}")
                if has_unexpanded_response_file(argv):
                    gaps.append(f"unexpanded response file leaves effective flags unknown for {action_id}")
                if not raw_directory:
                    gaps.append(f"working directory unavailable for {action_id}; relative paths are unresolved")
                inputs, outputs = discover_io(argv, working_directory=str(raw_directory or ""))
                if isinstance(row.get("output"), str) and row["output"] not in outputs:
                    outputs.append(row["output"])
                discovered_by_path: dict[str, dict[str, Any]] = {}
                if isinstance(row.get("inputs"), list):
                    for item in row["inputs"]:
                        if isinstance(item, Mapping) and item.get("mapping") == "exact-workspace-path" and isinstance(item.get("workspace_path"), str):
                            match = _case_path(item["workspace_path"], ".", root=root,
                                               run_root=unit.job.run_root, catalog=catalog)
                            if match is not None and match.is_file():
                                rel_path = match.relative_to(root).as_posix()
                                discovered_by_path[rel_path] = {
                                    "path": rel_path,
                                    "sha256": file_sha256(match),
                                    "size_bytes": match.stat().st_size,
                                }
                for declared in inputs:
                    match = _case_path(declared, raw_directory, root=root,
                                       run_root=unit.job.run_root, catalog=catalog)
                    if match is not None and match.is_file():
                        rel_path = match.relative_to(root).as_posix()
                        discovered_by_path.setdefault(rel_path, {
                            "path": rel_path,
                            "sha256": file_sha256(match),
                            "size_bytes": match.stat().st_size,
                        })
                normalized["discovered_inputs"] = [discovered_by_path[key] for key in sorted(discovered_by_path)]
                resolved_outputs: set[str] = set()
                if isinstance(row.get("outputs"), list):
                    for item in row["outputs"]:
                        if isinstance(item, Mapping) and item.get("mapping") == "exact-workspace-path" and isinstance(item.get("workspace_path"), str):
                            match = _case_path(item["workspace_path"], ".", root=root,
                                               run_root=unit.job.run_root, catalog=catalog)
                            if match is not None:
                                resolved_outputs.add(match.relative_to(root).as_posix())
                for output in outputs:
                    match = _case_path(output, raw_directory, root=root,
                                       run_root=unit.job.run_root, catalog=catalog)
                    if match is not None:
                        resolved_outputs.add(match.relative_to(root).as_posix())
                normalized["resolved_outputs"] = sorted(resolved_outputs)
                first_ordinal = int(ordinals[0]) if ordinals and isinstance(ordinals[0], int) else None
                action_exec_keys[action_id] = (parent_cmd_id, first_ordinal)
                action_entries.append((
                    {**normalized, "command_fingerprint": command_fingerprint(normalized)},
                    parent_cmd_id,
                    has_tool_call,
                ))
            if rows and (missing_action_env or not action_entries):
                gaps.append("per-action environment was not emitted; only sanitized empty facts are retained")
            if generic_protected is not None:
                driver_outputs = {
                    (cmd_id, tuple(action["resolved_outputs"]))
                    for action, cmd_id, _ in action_entries
                    if action["classification"] == "linker_driver" and action["resolved_outputs"]
                }
                unscoped_driver_outputs = {
                    tuple(action["resolved_outputs"])
                    for action, cmd_id, _ in action_entries
                    if action["classification"] == "linker_driver" and action["resolved_outputs"] and not cmd_id
                }
                actions = [
                    action
                    for action, cmd_id, has_tool_call in action_entries
                    if not (
                        action["classification"] == "linker"
                        and not has_tool_call
                        and action["resolved_outputs"]
                        and (
                            (cmd_id, tuple(action["resolved_outputs"])) in driver_outputs
                            or (not cmd_id and tuple(action["resolved_outputs"]) in unscoped_driver_outputs)
                        )
                    )
                ]
            else:
                actions = [action for action, _, _ in action_entries]
            artifacts = []
            cataloged_paths: set[Path] = set()
            for item in catalog.get("outputs", ()):
                candidate = (root / str(item.get("path", ""))).resolve()
                cataloged_paths.add(candidate)
                if root not in candidate.parents or not candidate.is_file() or candidate.is_symlink():
                    gaps.append(f"cataloged artifact unavailable: {PurePosixPath(str(item.get('path', 'unknown'))).name}")
                    continue
                actual = file_sha256(candidate)
                if actual != item.get("sha256"):
                    gaps.append(f"cataloged artifact hash mismatch: {PurePosixPath(str(item.get('path'))).name}")
                    continue
                artifact_id = hashlib.sha256(canonical_json({"case": case_id, "path": item["path"], "sha256": actual})).hexdigest()
                artifacts.append({**dict(item), "artifact_id": artifact_id,
                                  "run_path": candidate.relative_to(unit.job.run_root).as_posix()})
            supported_suffixes = {".o", ".obj", ".a", ".lib", ".so", ".dylib", ".dll", ".exe",
                                  ".bc", ".map", ".linkmap", ".debug", ".pdb"}
            known_paths = {str(item["run_path"]) for item in artifacts}
            build_root = root / "build"
            for candidate in (sorted(build_root.rglob("*")) if build_root.is_dir() else ()):
                if candidate.is_symlink() or not candidate.is_file() or candidate.stat().st_size > 512 * 1024 * 1024:
                    continue
                if candidate.resolve() in cataloged_paths:
                    continue
                if bookkeeping_reason(candidate.relative_to(root).as_posix()) is not None:
                    continue
                with candidate.open("rb") as stream:
                    prefix = stream.read(8)
                supported_magic = prefix.startswith((b"\x7fELF", b"MZ", b"!<arch>\n", b"!<thin>\n", b"BC\xc0\xde")) or prefix[:4] in {
                    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"}
                if candidate.suffix.lower() not in supported_suffixes and not supported_magic:
                    continue
                run_path = candidate.relative_to(unit.job.run_root).as_posix()
                if run_path in known_paths:
                    continue
                sha = file_sha256(candidate)
                artifact_id = hashlib.sha256(canonical_json({"case": case_id,
                    "path": candidate.relative_to(root).as_posix(), "sha256": sha})).hexdigest()
                artifacts.append({"path": candidate.relative_to(root).as_posix(), "kind": "discovered",
                                  "sha256": sha, "size_bytes": candidate.stat().st_size,
                                  "artifact_id": artifact_id, "run_path": run_path})
                known_paths.add(run_path)
            by_output: dict[str, list[dict[str, Any]]] = {}
            for action in actions:
                if action["classification"] not in {"compiler", "linker", "linker_driver", "archiver", "librarian"}:
                    continue
                for output in action["resolved_outputs"]:
                    by_output.setdefault(output, []).append(action)
            related_artifacts: set[str] = set()
            for artifact in artifacts:
                artifact_path = (unit.job.run_root / artifact["run_path"]).relative_to(root).as_posix()
                producers = by_output.get(artifact_path, [])
                producer = _resolve_producing_action(
                    producers,
                    ordered_capture=generic_protected is not None,
                    action_exec_keys=action_exec_keys,
                )
                if producer is not None:
                    producer["linked_artifact_ids"] = sorted(set([*producer["linked_artifact_ids"], artifact["artifact_id"]]))
                    producer["output_hashes"][artifact["artifact_id"]] = artifact["sha256"]
                    related_artifacts.add(artifact["artifact_id"])
                else:
                    gaps.append(f"no exact producing action resolved for {PurePosixPath(str(artifact['path'])).name}")
            for action in actions:
                action["input_artifact_ids"] = sorted({
                    artifact["artifact_id"] for artifact in artifacts
                    for item in action["discovered_inputs"]
                    if (unit.job.run_root / artifact["run_path"]).relative_to(root).as_posix() == item["path"]
                    and artifact["sha256"] == item["sha256"]})
                action["command_fingerprint"] = command_fingerprint(action)
            document = {"schema": PROVENANCE_SCHEMA, "case_id": _display(case_id), "actions": actions,
                        "artifacts": artifacts,
                        "relationships_exact": len(related_artifacts) == len(artifacts),
                        "relationship_count": len(related_artifacts), "gaps": list(dict.fromkeys(gaps))}
            artifact = _artifact(
                unit.job.run_root,
                _case_doc_path(unit, case_id, "build-command-provenance.json"),
                document,
            )
            unit.job.events.write("BUILD_COMMAND_PROVENANCE_CAPTURED", case_id=_display(case_id),
                                  action_count=len(actions), artifact_count=len(artifacts), gap_count=len(document["gaps"]))
            return {**document, "artifact": artifact,
                    "terminal_status": "COMPLETED_WITH_GAPS" if document["gaps"] else "SUCCEEDED"}
        return handler

    def inspection(case_id: str, active_cases: int | None = None):
        def handler(unit: UnitContext) -> Mapping[str, Any]:
            provenance_value = _stage_case(unit, "provenance", case_id)
            if provenance_value.get("terminal_status") == "NOT_APPLICABLE":
                document = {"schema": "appsec-review/binary-inspection-set/1",
                            "case_id": _display(case_id), "records": [], "gaps": []}
                return {**document, "artifact": _artifact(unit.job.run_root,
                        _case_doc_path(unit, case_id, "binary-inspections.json"), document),
                        "terminal_status": "NOT_APPLICABLE"}
            records, gaps = [], []
            pinned_records: dict[str, Mapping[str, Any]] = {}
            pinned_path = _case_root(unit, case_id) / "analysis" / "binary" / "records.json"
            try:
                if pinned_path.is_file() and not pinned_path.is_symlink() and pinned_path.stat().st_size <= 512 * 1024 * 1024:
                    raw_records = json.loads(pinned_path.read_text(encoding="utf-8"))
                    if isinstance(raw_records, list):
                        pinned_records = {str(item.get("sha256")): item for item in raw_records
                                          if isinstance(item, Mapping) and item.get("sha256")}
            except (OSError, ValueError, json.JSONDecodeError):
                gaps.append("pinned native binary-tool output was invalid")
            step_workers = _configured_step_workers(unit)
            case_conc = min(step_workers, max(1, int(active_cases or 1)))
            binary_workers = (
                min(MAX_BINARY_INSPECTION_WORKERS, max(1, step_workers // case_conc))
                if step_workers > 1
                else 1
            )
            raw_artifacts = list(provenance_value.get("artifacts", ()))

            def _inspect_one(artifact_item: Mapping[str, Any]) -> tuple[Path, dict[str, Any]]:
                bin_path = (unit.job.run_root / artifact_item["run_path"]).resolve()
                rec = {**inspect_binary(bin_path), "artifact_id": artifact_item["artifact_id"],
                       "run_path": artifact_item["run_path"], "catalog_kind": artifact_item.get("kind")}
                return bin_path, rec

            if len(raw_artifacts) <= 1 or binary_workers <= 1:
                inspected = [_inspect_one(item) for item in raw_artifacts]
            else:
                size = host_sizing.slots("binary-inspection", host_sizing.PYTHON_THREADS,
                                         fixed=binary_workers, ceiling=binary_workers)
                with CapacityExecutor(size, thread_name_prefix="postbuild-bin") as pool:
                    inspected = _await_ordered_futures([pool.submit(_inspect_one, item) for item in raw_artifacts])

            accepted_items: list[tuple[int, Mapping[str, Any], Path, dict[str, Any]]] = []
            for ordinal, (artifact, (path, record)) in enumerate(zip(raw_artifacts, inspected)):
                if record["sha256"] != artifact["sha256"]:
                    gaps.append(f"accepted artifact hash changed before inspection: {path.name}")
                    continue
                pinned = pinned_records.get(str(record["sha256"]))
                if pinned is not None:
                    pinned_symbols = pinned.get("symbols", ()) if isinstance(pinned.get("symbols"), list) else ()
                    record["pinned_tool_observation"] = {
                        "tool": "tool-native-cpp:1.0.0/nm+readelf",
                        "record_sha256": hashlib.sha256(canonical_json(pinned)).hexdigest(),
                        "symbol_count": len(pinned_symbols),
                        "metadata_sha256": hashlib.sha256(str(pinned.get("metadata", "")).encode()).hexdigest(),
                    }
                    record["symbols"] = {**dict(record.get("symbols", {})),
                                         "defined_names": [str(line).split(" ", 1)[0][:4096]
                                                           for line in pinned_symbols[:250_000]]}
                elif record.get("format") == "ELF":
                    record.setdefault("gaps", []).append("pinned nm/readelf observation was unavailable for this ELF artifact")
                accepted_items.append((ordinal, artifact, path, record))

            eligible = [
                (ordinal, path, record)
                for ordinal, _artifact, path, record in accepted_items
                if _peelf_eligible(path, record)
            ]
            # Binaries shipped with their own symbols are this build's code, not redistributables.
            eligible.sort(key=lambda entry: not has_companion_debug_file(entry[1]))
            dissected_count = 0
            failed_count = 0
            cursor = 0
            while (dissected_count < _PEELF_DISSECTION_CAP and failed_count < _PEELF_FAILURE_CAP
                   and cursor < len(eligible)):
                need = _PEELF_DISSECTION_CAP - dissected_count
                batch = eligible[cursor : cursor + need]
                cursor += len(batch)

                def _dissect_one(
                    entry: tuple[int, Path, dict[str, Any]],
                ) -> tuple[dict[str, Any], dict[str, Any] | None, list[str]]:
                    ordinal, bin_path, rec_snapshot = entry
                    scratch_parent = (
                        unit.unit_root
                        / "peelf-work"
                        / f"art-{ordinal:04d}-{str(rec_snapshot.get('artifact_id') or bin_path.name)[:16]}"
                    )
                    failures: list[str] = []
                    dissection = harvest_peelf_binary_dissection(
                        bin_path,
                        record=rec_snapshot,
                        run_root=unit.job.run_root,
                        repository_root=unit.job.repository_root,
                        scratch_parent=scratch_parent,
                        resolved_config_sha256=unit.job.resolved_config_sha256,
                        executor_factory=executor_factory,
                        failures=failures,
                    )
                    return rec_snapshot, dissection, failures

                if len(batch) <= 1 or binary_workers <= 1:
                    batch_outcomes = [_dissect_one(entry) for entry in batch]
                else:
                    with PublicationThreadPoolExecutor(
                        max_workers=min(binary_workers, len(batch)),
                        thread_name_prefix="postbuild-peelf",
                    ) as pool:
                        batch_outcomes = _await_ordered_futures([pool.submit(_dissect_one, entry) for entry in batch])
                for rec_target, dissection, failures in batch_outcomes:
                    if failures:
                        rec_target["gaps"] = [*rec_target.get("gaps", ()), *failures]
                    if failures and dissection is None:
                        failed_count += 1
                    if dissection is not None and dissected_count < _PEELF_DISSECTION_CAP:
                        rec_target["peelf_binary_dissection"] = dissection
                        dissected_count += 1

            if failed_count >= _PEELF_FAILURE_CAP and cursor < len(eligible):
                gaps.append(f"binary dissection stopped after {failed_count} failures; "
                            f"{len(eligible) - cursor} binaries were not dissected")

            for _ordinal, artifact, _path, record in accepted_items:
                records.append(record)
                gaps.extend(f"{PurePosixPath(artifact['run_path']).name}: {gap}" for gap in record.get("gaps", ()))
            document = {"schema": "appsec-review/binary-inspection-set/1", "case_id": _display(case_id),
                        "records": records, "gaps": list(dict.fromkeys(gaps))}
            artifact = _artifact(unit.job.run_root, _case_doc_path(unit, case_id, "binary-inspections.json"), document)
            unit.job.events.write("BUILD_ARTIFACTS_INSPECTED", case_id=_display(case_id),
                                  inspected_count=len(records), unsupported_count=sum(
                                      item.get("format") in {"unsupported", "malformed"} for item in records),
                                  truncated_count=sum(any(word in str(gap).lower() for word in ("bound", "truncat"))
                                                      for item in records for gap in item.get("gaps", ())),
                                  gap_count=len(document["gaps"]))
            return {**document, "artifact": artifact,
                    "terminal_status": "COMPLETED_WITH_GAPS" if document["gaps"] else "SUCCEEDED"}
        return handler

    def deterministic(case_id: str):
        def handler(unit: UnitContext) -> Mapping[str, Any]:
            provenance_value = _stage_case(unit, "provenance", case_id)
            inspection_value = _stage_case(unit, "inspection", case_id)
            if provenance_value.get("terminal_status") == "NOT_APPLICABLE":
                document = {"schema": "appsec-review/build-security-deterministic-results/1",
                            "case_id": _display(case_id), "rule_version": RULE_VERSION, "checks": [],
                            "counts": {"pass": 0, "fail": 0, "unknown": 0, "not_applicable": 0}, "gaps": []}
                return {**document, "artifact": _artifact(unit.job.run_root,
                        _case_doc_path(unit, case_id, "deterministic-results.json"), document),
                        "terminal_status": "NOT_APPLICABLE"}
            catalog = _case_catalog(unit, case_id)
            family = str(catalog.get("family") or catalog.get("mapping", {}).get("family") or "native")
            checks = deterministic_checks(provenance_value.get("actions", ()), inspection_value.get("records", ()),
                                          family=family)
            unknown = sum(item["status"] == "UNKNOWN" for item in checks)
            failed = sum(item["status"] == "FAIL" for item in checks)
            gaps = [f"{unknown} applicable deterministic checks remain unknown"] if unknown else []
            document = {"schema": "appsec-review/build-security-deterministic-results/1",
                        "case_id": _display(case_id), "rule_version": RULE_VERSION,
                        "checks": checks, "counts": {status.lower(): sum(item["status"] == status for item in checks)
                                                     for status in ("PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE")},
                        "gaps": gaps}
            artifact = _artifact(unit.job.run_root, _case_doc_path(unit, case_id, "deterministic-results.json"), document)
            unit.job.events.write("BUILD_SECURITY_CHECKS_COMPLETED", case_id=_display(case_id),
                                  check_count=len(checks), failed_count=failed, unknown_count=unknown,
                                  gap_count=len(gaps))
            return {**document, "artifact": artifact,
                    "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}
        return handler

    def prepare_inference(unit: UnitContext, _sorted_cases: list[str]) -> tuple[str, str]:
        from appsec_review.guidance.workers import publish_worker_guidance

        settings = unit.job.config.settings["model"]
        return publish_worker_guidance(
            unit.job.repository_root, unit.job.run_root, "post_build", model=settings
        )

    def inference(case_id: str, pre_guidance: tuple[str, str] | None = None):
        def handler(unit: UnitContext) -> Mapping[str, Any]:
            provenance_value = _stage_case(unit, "provenance", case_id)
            inspection_value = _stage_case(unit, "inspection", case_id)
            deterministic_value = _stage_case(unit, "deterministic", case_id)
            settings = unit.job.config.settings["model"]
            model_identity = {"provider": str(settings["provider"]), "model": str(settings["model"]),
                              "reasoning": str(settings["reasoning"])}
            if pre_guidance is not None:
                guidance, guidance_sha = pre_guidance
            else:
                from appsec_review.guidance.workers import publish_worker_guidance
                guidance, guidance_sha = publish_worker_guidance(
                    unit.job.repository_root, unit.job.run_root, "post_build", model=settings)
            model_identity["guidance_sha256"] = guidance_sha
            if provenance_value.get("terminal_status") == "NOT_APPLICABLE":
                document = {"schema": "appsec-review/build-security-inference/1",
                            "case_id": _display(case_id), "model_identity": model_identity,
                            "request_sha256": hashlib.sha256(canonical_json({"case": case_id,
                                "status": "NOT_APPLICABLE"})).hexdigest(), "model_calls": 0,
                            "observations": [], "rejections": [], "confirmed_count": 0,
                            "refuted_count": 0, "unvalidated_count": 0, "gaps": []}
                return {**document, "artifact": _artifact(unit.job.run_root,
                        _case_doc_path(unit, case_id, "inference-results.json"), document),
                        "terminal_status": "NOT_APPLICABLE"}
            actions = [{key: value.get(key) for key in ("project", "build_root", "configuration", "build_action_id",
                        "compile_unit_id", "linked_artifact_ids", "classification", "toolchain", "argv", "declared_inputs",
                        "working_directory", "discovered_inputs", "input_artifact_ids", "resolved_outputs",
                        "outputs", "output_hashes", "producer")} for value in provenance_value.get("actions", ())]
            records = [_project_inference_artifact(value) for value in inspection_value.get("records", ())]
            case_dissection = summarize_case_peelf_dissection(inspection_value.get("records", ()))
            bounds: PostBuildBounds = parse_post_build_bounds(unit.job.config.settings.get("bounds"))
            raw_request = {"schema": "appsec-review/build-security-inference-request/1", "guidance": GUIDANCE_IDENTITY,
                           "response_schema": INFERENCE_RESPONSE_SCHEMA,
                           "case_id": _display(case_id), "topology": {"actions": len(actions), "artifacts": len(records)},
                           "actions": actions, "artifacts": records, "deterministic_results": deterministic_value["checks"],
                           **({"peelf_binary_dissection": case_dissection} if case_dissection is not None else {}),
                           "guidance_bundle_sha256": guidance_sha,
                           # Hash the rows, not the stage documents: those name this attempt's own files,
                           # which would make the request differ in every attempt.
                           "artifact_admission": {"datasets": [
                               {"name": name, "producer": "job_post_build_security_assessment",
                                "accepted_sha256": hashlib.sha256(canonical_json(rows)).hexdigest()}
                               for name, rows in (("actions", actions), ("artifacts", records),
                                                  ("deterministic_results", deterministic_value["checks"]))]},
                           "coverage_gaps": list(dict.fromkeys([
                               *provenance_value.get("gaps", ()), *inspection_value.get("gaps", ()),
                               *deterministic_value.get("gaps", ())]))}
            request = bound_inference_prompt(raw_request, bounds)
            encoded = canonical_json(request)
            compaction_details: dict[str, Any] | None = None
            gaps: list[str] = []
            if not actions and not records:
                # Nothing was built for this case (the upstream gaps are already in the request's
                # coverage_gaps and in the earlier stages): there is no evidence a model could cite.
                gaps.append("no build actions or binary artifacts are available; build-security inference was not run")
                result = {"observations": [], "rejections": [], "confirmed_count": 0,
                          "refuted_count": 0, "unvalidated_count": 0}
                calls = 0
            elif not settings["enabled"]:
                gaps.append("build-security inference model is disabled; deterministic results remain authoritative")
                result = {"observations": [], "rejections": [], "confirmed_count": 0,
                          "refuted_count": 0, "unvalidated_count": 0}
                calls = 0
            else:
                budget_bytes = int(settings["max_input_tokens"]) * 4
                safe_json_bytes = _safe_inference_json_bytes(budget_bytes)
                if budget_bytes >= 4096 and len(encoded) > safe_json_bytes:
                    request, encoded = _compact_inference_request(request, budget_bytes)
                compaction_details = _compaction_gap_details(
                    request, unit_id=unit.unit_id, scope_id=_display(case_id),
                )
                if compaction_details is not None:
                    gaps.append(str(compaction_details["message"]))
                if len(encoded) > budget_bytes:
                    gaps.append("structured build-security inference request exceeded its configured input budget")
                    result = {"observations": [], "rejections": [], "confirmed_count": 0,
                              "refuted_count": 0, "unvalidated_count": 0}
                    calls = 0
                elif infer is None:
                    gaps.append("build-security inference model is unavailable; deterministic results remain authoritative")
                    result = {"observations": [], "rejections": [], "confirmed_count": 0,
                              "refuted_count": 0, "unvalidated_count": 0}
                    calls = 0
                else:
                    from dataclasses import asdict as _asdict_req
                    from appsec_review.inference.cyber_filter import is_json_embedded_cyber_refusal
                    from appsec_review.inference.errors import (
                        CopilotRoutingError, ExecutionLimit, ModelOutputError, ProviderError, failure_category,
                    )
                    from appsec_review.inference.response_remediation import (
                        _bound_previous_response,
                        emit_remediation_exhausted,
                        emit_remediation_started,
                        emit_remediation_succeeded,
                        extract_output_fault_diagnostics,
                        is_remediable_output_failure,
                        resolve_response_remediation_attempts,
                    )
                    from appsec_review.runtime import execution_safety as safety
                    from appsec_review.inference.execution import CallContext, Execution, RetryPolicy
                    from appsec_review.inference.refusal_fallback import refusal_fallback_of, with_refusals
                    import subprocess
                    base_model_request = ModelRequest(
                        schema=INFERENCE_PROPOSAL_SCHEMA, persona="build_supply_chain",
                        role="build_security_assessor", guidance=guidance, summary=request,
                        allowed_scanners=(), allowed_build_systems=(), allowed_components=(), allowed_paths=(),
                        allowed_build_units=(), provider=str(settings["provider"]), model=str(settings["model"]),
                        reasoning=str(settings["reasoning"]), max_input_tokens=int(settings["max_input_tokens"]),
                        max_output_tokens=int(settings["max_output_tokens"]))
                    model_request = base_model_request
                    validation_ctx = build_inference_validation_context(
                        actions,
                        inspection_value.get("records", ()),
                        case_id=_display(case_id),
                        raw_case_id=case_id,
                        wire_summary=request,
                    )
                    calls, proposal = 0, None
                    last_error: Exception | None = None
                    retries_cfg = int(settings["retries"])
                    timeout_sec = int(settings["timeout_seconds"])
                    explicit_rem = (
                        settings.get("response_remediation_attempts")
                        if isinstance(settings, Mapping) and "response_remediation_attempts" in settings
                        else unit.job.config.settings.get("response_remediation_attempts")
                        if isinstance(unit.job.config.settings, Mapping) and "response_remediation_attempts" in unit.job.config.settings
                        else None
                    )
                    eff_remediation = (
                        resolve_response_remediation_attempts(
                            explicit_rem,
                            settings=unit.job.config.settings,
                            run_root=unit.job.run_root,
                        )
                        if explicit_rem is not None or retries_cfg > 0
                        else 0
                    )
                    policy = RetryPolicy(retries_cfg + 1, True, True, True)
                    call_ctx = CallContext(
                        unit.job.run_root, unit.job.run_id,
                        "job_post_build_security_assessment", unit.job.attempt_id,
                        "inference", _display(case_id), case_id=_display(case_id),
                    )
                    engine = Execution(
                        timeout_seconds=max(1, policy.attempts) * timeout_sec,
                        max_calls=policy.attempts,
                        guidance_sha256=guidance_sha,
                        context=call_ctx,
                    )

                    def _fit_post_build_req(req: ModelRequest) -> ModelRequest:
                        if req.prior_response is None or len(canonical_json(_asdict_req(req))) <= budget_bytes:
                            return req
                        without_prev = replace(req, prior_response=None)
                        if len(canonical_json(_asdict_req(without_prev))) > budget_bytes:
                            return without_prev
                        raw_prev = req.prior_response
                        low, high = 64, len(raw_prev)
                        best = without_prev
                        while low <= high:
                            mid = (low + high) // 2
                            cand = replace(req, prior_response=_bound_previous_response(raw_prev, max_chars=mid))
                            if len(canonical_json(_asdict_req(cand))) <= budget_bytes:
                                best = cand
                                low = mid + 1
                            else:
                                high = mid - 1
                        return best

                    retry_reason = None
                    accepted = False
                    attempt = 1
                    rem_used = 0
                    last_fault_cause: str | None = None
                    while True:
                        raw_out: str | None = None
                        parsed_prop: Any = None
                        validation_reasons: tuple[str, ...] = ()
                        try:
                            proposal = engine.call(infer, model_request, timeout_seconds=timeout_sec,
                                                   retry_count=attempt - 1, retry_reason=retry_reason)
                            raw_out = proposal.raw_response
                            parsed_prop = proposal.proposal
                            if is_json_embedded_cyber_refusal(proposal.proposal):
                                raise ProviderError(
                                    "Model emitted JSON-embedded cyber policy refusal",
                                    retryable=True,
                                    code="content_filter_json",
                                )
                            try:
                                result = validate_inference(
                                    proposal.proposal,
                                    checks=deterministic_value["checks"],
                                    evidence_ids=validation_ctx.evidence_ids,
                                    evidence_aliases=validation_ctx.evidence_aliases,
                                    scope_aliases=validation_ctx.scope_aliases,
                                    container_scopes=validation_ctx.container_scopes,
                                    provenance_evidence=validation_ctx.provenance_evidence,
                                    bounds=bounds,
                                )
                            except ValueError as exc:
                                validation_reasons = (str(exc),)
                                raise ModelOutputError(str(exc), raw_response=proposal.raw_response) from exc
                            if not result["observations"] and result["rejections"]:
                                validation_reasons = tuple(
                                    f"observations[{rej.get('index', idx)}]: {rej.get('reason', 'rejected')}"
                                    for idx, rej in enumerate(result["rejections"][:20])
                                )
                                raise ModelOutputError(
                                    "; ".join(validation_reasons),
                                    raw_response=proposal.raw_response,
                                )
                            if rem_used > 0:
                                emit_remediation_succeeded(
                                    attempt=rem_used,
                                    max_attempts=eff_remediation,
                                    fault_cause_resolved=last_fault_cause or "schema_validation_error",
                                    schema=INFERENCE_PROPOSAL_SCHEMA,
                                    role=base_model_request.role,
                                    cell_id=_display(case_id),
                                    provider=base_model_request.provider,
                                    model=(engine.last_request or base_model_request).model,
                                    context=call_ctx,
                                    run_root=unit.job.run_root,
                                    job_id="job_post_build_security_assessment",
                                )
                            accepted = True
                            answered = refusal_fallback_of(proposal)
                            if answered is not None:
                                assert engine.last_request is not None
                                model_identity.update(
                                    model=engine.last_request.model, reasoning=engine.last_request.reasoning,
                                    refusal_fallback=answered)
                            break
                        except (ModelOutputError, CopilotRoutingError, ProviderError, TimeoutError, subprocess.TimeoutExpired, ExecutionLimit) as exc:
                            if isinstance(exc, CopilotRoutingError) and (safety.active() or exc.__cause__ is not None):
                                raise
                            last_error = exc
                            if (
                                isinstance(exc, ModelOutputError)
                                and is_remediable_output_failure(exc)
                                and "byte bound" not in str(exc)
                            ):
                                diag = extract_output_fault_diagnostics(
                                    validation_reasons if validation_reasons else exc,
                                    raw_output=raw_out,
                                    parsed_proposal=parsed_prop,
                                    expected_schema=INFERENCE_PROPOSAL_SCHEMA,
                                )
                                if not safety.active() and rem_used < eff_remediation:
                                    try:
                                        engine.deadline.wait(policy.delay(attempt), sleep=engine.sleep)
                                    except ExecutionLimit:
                                        break
                                    if engine.calls >= engine.max_calls:
                                        engine.extend_for_remediation(extra_calls=1, extra_timeout_seconds=timeout_sec)
                                    rem_used += 1
                                    last_fault_cause = diag.fault_cause
                                    emit_remediation_started(
                                        attempt=rem_used,
                                        max_attempts=eff_remediation,
                                        fault_cause=diag.fault_cause,
                                        error_count=len(diag.fault_reasons),
                                        schema=INFERENCE_PROPOSAL_SCHEMA,
                                        role=base_model_request.role,
                                        cell_id=_display(case_id),
                                        provider=base_model_request.provider,
                                        model=(engine.last_request or base_model_request).model,
                                        context=call_ctx,
                                        run_root=unit.job.run_root,
                                        job_id="job_post_build_security_assessment",
                                    )
                                    retry_reason = failure_category(exc).value
                                    model_request = _fit_post_build_req(
                                        replace(
                                            base_model_request,
                                            repair_errors=diag.fault_reasons,
                                            prior_response=diag.previous_response,
                                            remediation_attempt=rem_used,
                                        )
                                    )
                                    attempt += 1
                                    continue
                                if rem_used > 0:
                                    emit_remediation_exhausted(
                                        attempts_tried=rem_used,
                                        last_fault_cause=last_fault_cause or diag.fault_cause,
                                        schema=INFERENCE_PROPOSAL_SCHEMA,
                                        role=base_model_request.role,
                                        cell_id=_display(case_id),
                                        provider=base_model_request.provider,
                                        model=(engine.last_request or base_model_request).model,
                                        context=call_ctx,
                                        run_root=unit.job.run_root,
                                        job_id="job_post_build_security_assessment",
                                    )
                                break
                            try:
                                retry = engine.retry(attempt, exc, policy)
                            except ExecutionLimit:
                                retry = False
                            if not retry:
                                if rem_used > 0:
                                    emit_remediation_exhausted(
                                        attempts_tried=rem_used,
                                        last_fault_cause=last_fault_cause or "schema_validation_error",
                                        schema=INFERENCE_PROPOSAL_SCHEMA,
                                        role=base_model_request.role,
                                        cell_id=_display(case_id),
                                        provider=base_model_request.provider,
                                        model=(engine.last_request or base_model_request).model,
                                        context=call_ctx,
                                        run_root=unit.job.run_root,
                                        job_id="job_post_build_security_assessment",
                                    )
                                break
                            retry_reason = failure_category(exc).value
                            if rem_used == 0:
                                model_request = base_model_request
                            attempt += 1
                        finally:
                            calls = engine.calls
                    if not accepted:
                        gaps.append(with_refusals(
                            f"build-security inference failed after bounded retries ({type(last_error).__name__})",
                            last_error))
                        result = {"observations": [], "rejections": [], "confirmed_count": 0,
                                  "refuted_count": 0, "unvalidated_count": 0}
            if result.get("rejections"):
                gaps.append(f"{len(result['rejections'])} inference observations were rejected during evidence validation")
            document = {"schema": "appsec-review/build-security-inference/1", "case_id": _display(case_id),
                        "model_identity": model_identity, "request_sha256": hashlib.sha256(encoded).hexdigest(),
                        "model_calls": calls,
                        **({"compaction": compaction_details} if compaction_details is not None else {}),
                        **result, "gaps": gaps}
            artifact = _artifact(unit.job.run_root, _case_doc_path(unit, case_id, "inference-results.json"), document)
            unit.job.events.write("BUILD_SECURITY_INFERENCE_COMPLETED", case_id=_display(case_id), model_calls=calls,
                                  observation_count=len(result["observations"]), confirmed_count=result["confirmed_count"],
                                  refuted_count=result["refuted_count"], gap_count=len(gaps))
            return {**document, "artifact": artifact,
                    "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}
        return handler

    def index_case(case_id: str):
        def handler(unit: UnitContext) -> Mapping[str, Any]:
            provenance_value = _stage_case(unit, "provenance", case_id)
            inspection_value = _stage_case(unit, "inspection", case_id)
            deterministic_value = _stage_case(unit, "deterministic", case_id)
            inference_value = _stage_case(unit, "inference", case_id)
            upstream = unit.output("load.accepted_cpp_build")["upstream_manifest"]
            artifacts = [provenance_value.get("artifact", {}), inspection_value.get("artifact", {}),
                         deterministic_value.get("artifact", {}), inference_value.get("artifact", {})]
            stage_hashes = {}
            for stage, value in (("provenance", provenance_value), ("inspection", inspection_value),
                                 ("deterministic", deterministic_value), ("inference", inference_value)):
                document = _read_json_artifact(unit.job.run_root, value["artifact"])
                if document != {key: item for key, item in value.items() if key not in {"artifact", "terminal_status"}}:
                    raise ValueError(f"{stage} stage content differs from its immutable artifact")
                stage_hashes[stage] = value["artifact"]["sha256"]
            has_peelf_dissection = any(
                isinstance(r.get("peelf_binary_dissection"), Mapping)
                for r in inspection_value.get("records", ())
            )
            build_configuration = _build_configuration(_case_catalog(unit, case_id))
            fingerprint = shard_fingerprint(command_artifacts=[item.get("protected_argv_artifact", {})
                for item in provenance_value.get("actions", ())],
                binary_hashes=[item["sha256"] for item in inspection_value.get("records", ())],
                tool_identity={"parser": PARSER_VERSION, "normalizer": NORMALIZER_VERSION,
                               "images": sorted({str(item.get("toolchain", {}).get("image_digest"))
                                                 for item in provenance_value.get("actions", ())}),
                               "tools": sorted({str(item.get("toolchain", {}).get("tool_version"))
                                                for item in provenance_value.get("actions", ())}),
                               "executables": sorted({str(item.get("toolchain", {}).get("executable"))
                                                      for item in provenance_value.get("actions", ())})},
                model_identity=inference_value["model_identity"], upstream_manifest_sha256=upstream["sha256"],
                stage_hashes=stage_hashes, semantic_inputs={
                    "target_snapshot": unit.job.source_fingerprint,
                    "family": _case_catalog(unit, case_id).get("family") or
                              _case_catalog(unit, case_id).get("mapping", {}).get("family") or "native",
                    "model_settings": dict(unit.job.config.settings["model"]),
                    "build_configuration": build_configuration,
                    **({"peelf_fn_index_v": 1} if has_peelf_dissection else {}),
                    # Identical archives at two paths each own their members.
                    "archive_member_identity": 2,
                })
            shard_id = f"build-security-{case_id}"
            shard_suffix = hashlib.sha256(shard_id.encode()).hexdigest()[:16]
            path = _job_open_sqlite(unit.job, BUILD_SECURITY, f"{fingerprint}-{shard_suffix}.sqlite")
            reused = path.exists()
            if not reused:
                path.parent.mkdir(parents=True, exist_ok=True)
                builder = IndexBuilder(path, name="build_security", fingerprint=fingerprint,
                                       target_snapshot=unit.job.source_fingerprint, shard_id=shard_id)
                action_ids: dict[str, str] = {}
                compile_ids: dict[str, str] = {}
                source_ids: dict[str, str] = {}
                source_meta: dict[str, Mapping[str, Any]] = {}
                for action in provenance_value.get("actions", ()):
                    identity = LogicalIdentity.derive(EntityKind.BUILD_ACTION, unit.job.source_fingerprint,
                        {"case": case_id, "action": action["build_action_id"], "fingerprint": action["command_fingerprint"]})
                    action_ids[action["build_action_id"]] = identity.value
                    payload = {**dict(action), "shard": shard_id, "producer": "job_post_build_security_assessment"}
                    builder.add_entity(EntityRecord(identity, action["build_action_id"], action["build_action_id"],
                        " ".join(action.get("argv", ())), payload))
                    if action.get("compile_unit_id"):
                        compile_id = LogicalIdentity.derive(EntityKind.COMPILE_UNIT, unit.job.source_fingerprint,
                            {"case": case_id, "compile_unit": action["compile_unit_id"]})
                        compile_ids[action["compile_unit_id"]] = compile_id.value
                        builder.add_entity(EntityRecord(compile_id, action["compile_unit_id"],
                            PurePosixPath(str(action.get("declared_inputs", ["compile-unit"])[0])).name,
                            "compile unit", {"project": action["project"], "build_root": action["build_root"],
                            "configuration": action["configuration"], "compile_unit": action["compile_unit_id"],
                            "producer": action["producer"], "shard": shard_id}))
                        builder.add_relation(RelationRecord(RelationKind.DERIVED_FROM, compile_id.value,
                                                           identity.value, True, 1.0))
                binary_ids: dict[str, str] = {}
                binary_paths: dict[str, str] = {}
                dependency_ids: set[str] = set()
                case_build_rel = (_case_root(unit, case_id) / "build").relative_to(unit.job.run_root).as_posix()
                for record in inspection_value.get("records", ()):
                    kind = {"object": EntityKind.OBJECT_FILE, "archive": EntityKind.LIBRARY,
                            "shared_library": EntityKind.LIBRARY, "pie_executable": EntityKind.EXECUTABLE,
                            "dll": EntityKind.LIBRARY,
                            "dylib": EntityKind.LIBRARY, "executable": EntityKind.EXECUTABLE}.get(
                                str(record.get("kind")), EntityKind.EVIDENCE_ARTIFACT)
                    identity = LogicalIdentity.derive(kind, unit.job.source_fingerprint,
                        {"case": case_id, "artifact": record["artifact_id"], "sha256": record["sha256"]})
                    binary_ids[record["artifact_id"]] = identity.value
                    run_path = PurePosixPath(str(record["run_path"])).as_posix()
                    if binary_paths.setdefault(run_path, identity.value) != identity.value:
                        raise ValueError(f"multiple inspected binaries resolve to {run_path}")
                    builder.add_entity(EntityRecord(identity, record["artifact_id"],
                        PurePosixPath(str(record["run_path"])).name, f"{record.get('format', 'unsupported')} {record.get('kind', 'unknown')}",
                        {**dict(record), "project": case_id,
                         "build_root": case_build_rel,
                         "configuration": build_configuration, "linked_artifact": record["artifact_id"],
                         "producer": "job_cpp_compiled_analysis", "shard": shard_id}))
                    for member in record.get("archive_members", ()):
                        member_id = LogicalIdentity.derive(EntityKind.OBJECT_FILE, unit.job.source_fingerprint,
                            {"case": case_id, "artifact": record["artifact_id"],
                             "archive": record["sha256"], "member": member.get("name"),
                             "size": member.get("size"), "index": member.get("index")})
                        builder.add_entity(EntityRecord(member_id, str(member.get("name")), str(member.get("name")),
                            "archive member", {"archive": record["artifact_id"], "member": dict(member),
                            "project": case_id, "shard": shard_id}))
                        builder.add_relation(RelationRecord(RelationKind.CONTAINS, identity.value,
                                                           member_id.value, True, 1.0))
                    for dependency in record.get("dependencies", ()):
                        dependency_id = LogicalIdentity.derive(EntityKind.LIBRARY, unit.job.source_fingerprint,
                            {"loader_dependency": dependency, "platform": record.get("format")})
                        if dependency_id.value not in dependency_ids:
                            dependency_ids.add(dependency_id.value)
                            builder.add_entity(EntityRecord(dependency_id, str(dependency), str(dependency),
                                "loader dependency", {"dependency": dependency, "producer": "binary-loader-metadata",
                                "project": case_id, "shard": shard_id}))
                        builder.add_relation(RelationRecord(RelationKind.DEPENDS_ON, identity.value,
                                                           dependency_id.value, True, 1.0))
                for action in provenance_value.get("actions", ()):
                    source = compile_ids.get(str(action.get("compile_unit_id"))) or action_ids[action["build_action_id"]]
                    for artifact_id in action.get("linked_artifact_ids", ()):
                        if artifact_id in binary_ids:
                            relation = RelationKind.COMPILES_TO if action.get("classification") == "compiler" else RelationKind.LINKS_INTO
                            builder.add_relation(RelationRecord(relation, source, binary_ids[artifact_id], True, 1.0))
                            output_id = binary_ids[artifact_id]
                            for item in action.get("discovered_inputs", ()):
                                input_path = item["path"]
                                input_name = PurePosixPath(input_path).name
                                if action.get("classification") == "compiler" and PurePosixPath(str(input_path)).suffix.lower() in {
                                    ".c", ".cc", ".cpp", ".cxx", ".c++", ".m", ".mm", ".s", ".asm"}:
                                    if str(input_path) not in source_ids:
                                        source_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, unit.job.source_fingerprint,
                                            {"path": input_path, "compile_unit": action.get("compile_unit_id")})
                                        source_ids[str(input_path)] = source_id.value
                                        source_meta[str(input_path)] = item
                                        builder.add_entity(EntityRecord(source_id, str(input_path), input_name,
                                            "compiled source", {"path": input_path, "project": action["project"],
                                            "build_root": action["build_root"], "configuration": action["configuration"],
                                            "producer": action["producer"], "shard": shard_id}))
                                    builder.add_relation(RelationRecord(RelationKind.COMPILES_TO,
                                        source_ids[str(input_path)], output_id, True, 1.0))
                            for input_artifact in action.get("input_artifact_ids", ()):
                                input_id = binary_ids.get(input_artifact)
                                if input_id is not None and input_id != output_id:
                                    builder.add_relation(RelationRecord(RelationKind.LINKS_INTO,
                                        input_id, output_id, True, 1.0))
                if has_peelf_dissection:
                    case_dir = _case_root(unit, case_id)
                    for record in inspection_value.get("records", ()):
                        art_id = record.get("artifact_id")
                        if art_id not in binary_ids:
                            continue
                        for fn_item in extract_indexable_dissected_functions(
                            record,
                            known_source_paths=source_ids.keys(),
                        ):
                            fn_name = fn_item["function"]
                            fn_va = fn_item["va"]
                            fn_identity = LogicalIdentity.derive(
                                EntityKind.BINARY_FUNCTION,
                                unit.job.source_fingerprint,
                                {
                                    "case": case_id,
                                    "artifact": record["artifact_id"],
                                    "sha256": record["sha256"],
                                    "va": fn_va,
                                    "name": fn_name,
                                },
                            )
                            matched_source_path = fn_item.get("matched_source_path")
                            matched_line = fn_item.get("matched_line")
                            location: SourceLocation | None = None
                            if (
                                isinstance(matched_source_path, str)
                                and matched_source_path
                                and isinstance(matched_line, int)
                                and matched_line >= 1
                            ):
                                meta_entry = source_meta.get(matched_source_path, {})
                                src_sha = str(meta_entry.get("sha256") or "")
                                src_size = int(meta_entry.get("size_bytes") or 0)
                                if len(src_sha) != 64:
                                    cand_file = case_dir / matched_source_path
                                    if cand_file.is_file() and not cand_file.is_symlink():
                                        src_sha = file_sha256(cand_file)
                                        src_size = cand_file.stat().st_size
                                if len(src_sha) == 64:
                                    mapping_method = str(fn_item.get("mapping_method") or "peelf-dwarf")
                                    location = SourceLocation(
                                        target_snapshot=unit.job.source_fingerprint,
                                        path=matched_source_path,
                                        file_sha256=src_sha,
                                        start_byte=0,
                                        end_byte=max(0, src_size),
                                        start_line=matched_line,
                                        end_line=matched_line,
                                        start_column=1,
                                        end_column=1,
                                        producer_location={
                                            "source_file": str(fn_item.get("source_file") or matched_source_path),
                                            "line": matched_line,
                                        },
                                        mapping_method=mapping_method,
                                        confidence=1.0 if mapping_method == "peelf-dwarf-exact" else 0.95,
                                        ambiguous=False,
                                    )
                            fn_payload = {
                                **fn_item["payload"],
                                "project": case_id,
                                "shard": shard_id,
                            }
                            builder.add_entity(
                                EntityRecord(
                                    fn_identity,
                                    f"{record['artifact_id']}:{fn_va or fn_name}",
                                    fn_name,
                                    fn_item["summary"],
                                    fn_payload,
                                    location=location,
                                )
                            )
                            builder.add_relation(
                                RelationRecord(
                                    RelationKind.CONTAINS,
                                    binary_ids[record["artifact_id"]],
                                    fn_identity.value,
                                    True,
                                    1.0,
                                )
                            )
                            if matched_source_path in source_ids:
                                builder.add_relation(
                                    RelationRecord(
                                        RelationKind.COMPILES_TO,
                                        source_ids[matched_source_path],
                                        fn_identity.value,
                                        True,
                                        1.0,
                                    )
                                )
                evidence_entities = {**action_ids, **compile_ids, **binary_ids}
                hash_entities: dict[str, set[str]] = {}
                for record in inspection_value.get("records", ()):
                    hash_entities.setdefault(record["sha256"], set()).add(binary_ids[record["artifact_id"]])
                evidence_entities.update({sha: next(iter(ids)) for sha, ids in hash_entities.items() if len(ids) == 1})

                def evidence_entity(evidence_id: str, scope: str) -> str | None:
                    subject = evidence_entities.get(scope)
                    if subject in hash_entities.get(evidence_id, ()):
                        return subject
                    return evidence_entities.get(evidence_id)

                first_action = next(iter(provenance_value.get("actions", ())), {})
                common_scope = {"project": first_action.get("project", case_id),
                                "build_root": first_action.get("build_root", case_build_rel),
                                "configuration": build_configuration,
                                "shard": shard_id}
                for check in deterministic_value.get("checks", ()):
                    check_identity = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, unit.job.source_fingerprint,
                        {"case": case_id, "rule_version": RULE_VERSION, "check": check.get("check_id"),
                         "scope": check.get("scope")})
                    builder.add_entity(EntityRecord(check_identity,
                        f"deterministic:{check.get('check_id')}:{check.get('scope')}",
                        str(check.get("check_id")), f"{check.get('status')} {check.get('rationale')}",
                        {**dict(check), **common_scope, "producer": "deterministic-build-security-rules"}))
                    for evidence_id in check.get("evidence", ()):
                        endpoint = evidence_entity(str(evidence_id), str(check.get("scope")))
                        if endpoint:
                            builder.add_relation(RelationRecord(RelationKind.OBSERVED_AT,
                                check_identity.value, endpoint, True, 1.0))
                for observation in inference_value.get("observations", ()):
                    identity = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, unit.job.source_fingerprint,
                        {"case": case_id, "observation": observation["observation_id"]})
                    builder.add_entity(EntityRecord(identity, observation["observation_id"],
                        observation["check_id"], observation["claim"], {**dict(observation), "project": case_id,
                        "configuration": build_configuration, "producer": "bounded_inference", "shard": shard_id}))
                    for evidence_id in observation.get("evidence_ids", ()):
                        endpoint = evidence_entity(str(evidence_id), str(observation.get("scope")))
                        if endpoint:
                            builder.add_relation(RelationRecord(RelationKind.OBSERVED_AT,
                                identity.value, endpoint, True, 1.0))
                shard_gaps = list(dict.fromkeys([
                    *provenance_value.get("gaps", ()), *inspection_value.get("gaps", ()),
                    *deterministic_value.get("gaps", ()), *inference_value.get("gaps", ()),
                ]))
                builder.add_coverage("post-build-security", "partial" if shard_gaps else "complete",
                                     "; ".join(bounded_gap_messages(shard_gaps, 20)) or None)
                sha = builder.build()
            else:
                sha = IndexBuilder(path, name="build_security", fingerprint=fingerprint,
                                   target_snapshot=unit.job.source_fingerprint,
                                   shard_id=shard_id).attest_existing()
                shard_gaps = list(dict.fromkeys([
                    *provenance_value.get("gaps", ()), *inspection_value.get("gaps", ()),
                    *deterministic_value.get("gaps", ()), *inference_value.get("gaps", ()),
                ]))
            identity = IndexIdentity("build_security", "appsec-review/retrieval-index/2", sha, fingerprint,
                path.relative_to(unit.job.run_root).as_posix(),
                {"job": "job_post_build_security_assessment", "unit": unit.unit_id,
                 "rule_version": RULE_VERSION, "parser_version": PARSER_VERSION,
                 "normalizer_version": NORMALIZER_VERSION, "guidance_identity": GUIDANCE_IDENTITY},
                tuple(shard_gaps), shard_id)
            unit.job.events.write("BUILD_SECURITY_SHARD_PUBLISHED", case_id=_display(case_id),
                                  shard=shard_id, fingerprint=fingerprint, reused=reused,
                                  resumption_count=int(reused), gap_count=len(shard_gaps))
            return {"index_identity": asdict(identity), "index_reused": reused,
                    "artifact": _artifact(unit.job.run_root, path), "source_artifacts": artifacts,
                    "gaps": [], "terminal_status": "SUCCEEDED"}
        return handler

    def publish(unit: UnitContext) -> Mapping[str, Any]:
        upstream = unit.output("load.accepted_cpp_build")["upstream_manifest"]
        manifest_path = (unit.job.run_root / upstream["path"]).resolve()
        manifest_sha = str(upstream["sha256"])
        manifest, _ = load_verified_manifest(unit.job.run_root, manifest_path, manifest_sha)
        existing = [IndexIdentity(**{**value, "gaps": tuple(value.get("gaps", ()))})
                    for value in manifest["indexes"] if value["name"] != "build_security"]
        indexed = unit.output("index.native_units")["projects"]
        current = [IndexIdentity(**{**value["index_identity"],
                                    "gaps": tuple(value["index_identity"].get("gaps", ()))})
                   for value in indexed.values()]
        destination = _job_output_file(unit.job, BUILD_SECURITY_DOCUMENTS, "index-manifest.json")
        write_manifest(destination, run_id=_job_run_id(unit.job), target_snapshot=unit.job.source_fingerprint,
            target_root=getattr(unit.job, "target_root", None) or Path(), indexes=(*existing, *current),
            upstream_manifests=({"path": manifest_path.relative_to(unit.job.run_root).as_posix(), "sha256": manifest_sha},))
        load_verified_manifest(unit.job.run_root, destination, file_sha256(destination))
        summary_gaps = list(dict.fromkeys([
            *unit.output("load.accepted_cpp_build").get("gaps", ()),
            *(item for value in indexed.values() for item in value["index_identity"].get("gaps", ())),
        ]))
        for gap in summary_gaps:
            _job_record_gap(unit.job, {"code": "post_build_security_gap", "message": str(gap)}, unit_id=unit.unit_id)
        summary = {"schema": SCHEMA, "case_count": len(indexed), "shard_count": len(current),
                   "gaps": summary_gaps, "rule_version": RULE_VERSION, "parser_version": PARSER_VERSION,
                   "normalizer_version": NORMALIZER_VERSION}
        summary_artifact = _artifact(
            unit.job.run_root,
            _job_output_file(unit.job, BUILD_SECURITY_DOCUMENTS, "post-build-security-summary.json"),
            summary,
        )
        unit.job.events.write("POST_BUILD_SECURITY_ASSESSMENT_COMPLETED", case_count=len(indexed),
                              shard_count=len(current), gap_count=len(summary_gaps))
        return {"schema": SCHEMA, "artifact": summary_artifact,
                "index_manifest": _artifact(unit.job.run_root, destination), "item_count": len(current),
                "gaps": [], "terminal_status": "SUCCEEDED"}

    units: list[Unit] = [Unit("load.accepted_cpp_build", load)]
    units.append(Unit("provenance.native_units", aggregate(provenance), ("load.accepted_cpp_build",)))
    units.append(
        Unit(
            "inspection.native_units",
            aggregate(inspection, prepare=lambda _unit, sorted_cases: len(sorted_cases)),
            ("provenance.native_units",),
        )
    )
    units.append(Unit("deterministic.native_units", aggregate(deterministic),
                      ("provenance.native_units", "inspection.native_units")))
    units.append(Unit("inference.native_units", aggregate(inference, prepare=prepare_inference),
                      ("provenance.native_units", "inspection.native_units", "deterministic.native_units")))
    units.append(Unit("index.native_units", aggregate(index_case),
                      ("load.accepted_cpp_build", "provenance.native_units", "inspection.native_units",
                       "deterministic.native_units", "inference.native_units")))
    units.append(Unit("publication.publish_handoff", publish, ("index.native_units",)))
    values = tuple(units)
    implementation = None
    return Job(
        JOB_ID,
        "post_build_security_assessment",
        UnitExecutor(values).execute,
        input_validators=(_validate_config,),
        schema_identity=SCHEMA,
        implementation_identity=implementation,
        validation_identity=implementation,
        units=values,
        produces=PRODUCES,
        strict_gaps=False,
        consumes=CONSUMES,
        target_access=TargetAccess.CHECKOUT,
        schedule_after=("job_cpp_compiled_analysis",),
    )
