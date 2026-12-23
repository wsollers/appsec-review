"""Opt-in isolated container execution for PoC reproduction and post-patch re-verification (T-061/T-074).

Execution is strictly forbidden unless ``execute_in_sandbox=True`` is explicitly configured, and
every container invocation runs with ``--network none``, ``--cap-drop ALL``, ``no-new-privileges``,
a read-only root filesystem, a read-only ``/workspace`` mount during trigger/control execution,
a bounded ``/tmp`` scratch tmpfs, and separate host-owned execution receipts outside the workspace.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
from typing import Any

from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.compiler_options import split_code_loading_options
from appsec_review.storage import atomic_bytes

from .buildcheck import DROP_FLAGS, DROP_PREFIXES, DROP_WITH_VALUE, Names, dropped_options
from .buildctx import CONTAINER_ROOT, BuildUnit, WorkspaceSourceFile, workspace_bytes
from .package import render_slim_reproducer, source_file_name
from .poc_execution_gate import (
    PocExecutionBlockedByPolicyError,
    SANDBOX_EXECUTION_SCHEMA,
    SANDBOX_REPRO_VALIDATION_SCHEMA,
    guard_command_against_poc_execution,
    guard_sandbox_command,
)
from .source import WriterAnswer
from ..precompiled_headers import frontend_headers, split_forced_headers

DEFAULT_SANITIZER_FLAGS: tuple[str, ...] = ("-fsanitize=address,undefined", "-fno-omit-frame-pointer")
DEFAULT_DEBUG_FLAGS: tuple[str, ...] = ("-g", "-O1")
SANDBOX_RUNTIME_ENV: Mapping[str, str] = {
    "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=0:exitcode=77",
    "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1:exitcode=78",
}

_ASAN_RE = re.compile(r"(?:ERROR|SUMMARY):\s*AddressSanitizer:[^\r\n]{0,240}")
_UBSAN_RE = re.compile(r"(?:SUMMARY:\s*UndefinedBehaviorSanitizer:[^\r\n]{0,240}|[^\r\n]{0,120}\bruntime error:\s*[^\r\n]{1,200})")
_OTHER_SAN_RE = re.compile(r"(?:ERROR|WARNING|SUMMARY):\s*(?:Leak|Memory|Thread)Sanitizer:[^\r\n]{0,240}")
_EXCERPT_LIMIT = 2000


def _excerpt(data: bytes, limit: int = _EXCERPT_LIMIT) -> str:
    return data[:limit].decode("utf-8", "replace").encode("utf-8")[:limit].decode("utf-8", "ignore")


def effective_sanitizer_flags(
    configured_flags: Sequence[str] = (),
    *,
    run_root: Path | None = None,
    build_unit_id: str | None = None,
) -> tuple[str, ...]:
    """Resolve ASan/UBSan flags from ``job_sanitizer_build`` when present, else configured defaults."""
    if run_root is not None:
        summary_candidates = sorted(
            Path(run_root).glob("jobs/job_sanitizer_build/*/current/out/sanitizer_build_summary/*.json")
        )
        for path in summary_candidates:
            if path.is_symlink() or not path.is_file():
                continue
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(doc, Mapping):
                continue
            if build_unit_id is not None:
                units = doc.get("units")
                if isinstance(units, list):
                    matched = next(
                        (u for u in units if isinstance(u, Mapping) and u.get("build_unit_id") == build_unit_id),
                        None,
                    )
                    if isinstance(matched, Mapping) and isinstance(matched.get("flags"), list) and matched["flags"]:
                        flags = [str(f) for f in matched["flags"] if isinstance(f, str) and f.startswith("-")]
                        if flags:
                            if "-fno-omit-frame-pointer" not in flags:
                                flags.append("-fno-omit-frame-pointer")
                            return tuple(dict.fromkeys(flags))
            raw_flags = doc.get("flags")
            if isinstance(raw_flags, list) and raw_flags:
                flags = [str(f) for f in raw_flags if isinstance(f, str) and f.startswith("-")]
                if flags:
                    if "-fno-omit-frame-pointer" not in flags:
                        flags.append("-fno-omit-frame-pointer")
                    return tuple(dict.fromkeys(flags))
    if configured_flags:
        flags = [str(f) for f in configured_flags if isinstance(f, str) and f.startswith("-")]
        has_asan = any("address" in f for f in flags if f.startswith("-fsanitize="))
        has_ubsan = any("undefined" in f for f in flags if f.startswith("-fsanitize="))
        if has_asan and not has_ubsan:
            flags = [
                ("-fsanitize=address,undefined" if f == "-fsanitize=address" else f)
                for f in flags
            ]
        if not any(f.startswith("-fsanitize=") for f in flags):
            flags.insert(0, "-fsanitize=address,undefined")
        if "-fno-omit-frame-pointer" not in flags:
            flags.append("-fno-omit-frame-pointer")
        return tuple(dict.fromkeys(flags))
    return DEFAULT_SANITIZER_FLAGS


def classify_sandbox_stream(
    exit_code: int | None,
    timed_out: bool,
    stdout: bytes,
    stderr: bytes,
) -> dict[str, Any]:
    """Classify one sandboxed entrypoint run from exit code and output streams."""
    combined = (stderr + b"\n" + stdout).decode("utf-8", "replace")
    sanitizer_kind: str | None = None
    sanitizer_summary: str | None = None

    asan_match = _ASAN_RE.search(combined)
    ubsan_match = _UBSAN_RE.search(combined)
    other_match = _OTHER_SAN_RE.search(combined)
    if asan_match is not None:
        sanitizer_kind = "address"
        sanitizer_summary = asan_match.group(0).strip()[:300]
    elif ubsan_match is not None:
        sanitizer_kind = "undefined"
        sanitizer_summary = ubsan_match.group(0).strip()[:300]
    elif other_match is not None:
        sanitizer_kind = "sanitizer"
        sanitizer_summary = other_match.group(0).strip()[:300]

    sanitizer_detected = sanitizer_kind is not None
    docker_launch_error = exit_code in {125, 126, 127}
    crashed = bool(
        not timed_out
        and not docker_launch_error
        and (sanitizer_detected or (exit_code is not None and exit_code != 0))
    )
    return {
        "exit_code": exit_code,
        "timed_out": bool(timed_out),
        "launch_error": docker_launch_error,
        "crashed": crashed,
        "sanitizer_detected": sanitizer_detected,
        "sanitizer_kind": sanitizer_kind,
        "sanitizer_summary": sanitizer_summary,
        "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
        "stdout_excerpt": _excerpt(stdout),
        "stderr_excerpt": _excerpt(stderr),
    }


def _receipt_ref(run_root: Path | None, outcome: Any) -> dict[str, str] | None:
    receipt = getattr(outcome, "execution_receipt", None)
    if run_root is None or receipt is None or not Path(receipt).is_file():
        return None
    try:
        return artifact_ref(run_root, Path(receipt))
    except (ValueError, OSError):
        return None


def _base_compiler_flags(
    argv: Sequence[str],
    unit_source: str,
    names: Names,
) -> list[str]:
    argv, forced = split_forced_headers(argv)
    container_source = f"{CONTAINER_ROOT}/{unit_source}"
    kept: list[str] = [argv[0]]
    captured, _ = split_code_loading_options(argv[1:])
    index = 0
    while index < len(captured):
        item = captured[index]
        if item in DROP_WITH_VALUE:
            index += 2
            continue
        if item in DROP_FLAGS or item.startswith(DROP_PREFIXES):
            index += 1
            continue
        if item == container_source or (
            not item.startswith("-")
            and item.endswith((".c", ".cc", ".cpp", ".cxx", ".c++"))
            and PurePosixPath(item).name == PurePosixPath(unit_source).name
        ):
            index += 1
            continue
        if item.startswith(("-O", "-fsanitize", "-fno-sanitize")) or re.fullmatch(r"-g[0-9a-z-]*", item):
            index += 1
            continue
        kept.append(item)
        index += 1
    for directory in names.quote_directories:
        qpath = CONTAINER_ROOT if directory in ("", ".") else f"{CONTAINER_ROOT}/{directory.strip('/')}"
        kept.extend(("-iquote", qpath))
    kept.extend(("-iquote", f"{CONTAINER_ROOT}/{names.directory}"))
    kept.extend(frontend_headers(forced))
    return kept


def _invoke_sandbox(
    executor: Any,
    argv: Sequence[str],
    *,
    workspace: Path,
    working_directory: str,
    environment: Mapping[str, str],
    timeout_seconds: int,
    evidence_root: Path,
    read_only_workspace: bool,
) -> Any:
    if hasattr(executor, "execute_sandbox"):
        return executor.execute_sandbox(
            tuple(argv),
            workspace=workspace,
            working_directory=working_directory,
            environment=environment,
            timeout_seconds=timeout_seconds,
            evidence_root=evidence_root,
            read_only_workspace=read_only_workspace,
        )
    if getattr(executor, "supports_sandbox", False) is True:
        return executor.execute(
            tuple(argv),
            workspace=workspace,
            working_directory=working_directory,
            environment=environment,
        )
    raise PocExecutionBlockedByPolicyError("executor does not implement isolated execute_sandbox")


def _extra_link_objects(unit: BuildUnit) -> list[str]:
    target_stem = PurePosixPath(unit.command.source).name + ".o"
    target_alt = PurePosixPath(unit.command.source).stem + ".o"
    extras: list[str] = []
    for rel in unit.objects:
        leaf = PurePosixPath(rel).name
        lower_leaf = leaf.lower()
        if leaf in {target_stem, target_alt}:
            continue
        if lower_leaf in {"main.o", "main.c.o", "main.cc.o", "main.cpp.o", "main.cxx.o"}:
            continue
        extras.append(f"{CONTAINER_ROOT}/{rel}")
    return extras[:64]


def run_native_poc_sandbox(
    executor: Any,
    unit: BuildUnit,
    *,
    workspace_root: Path,
    scratch_directory: str,
    answer: WriterAnswer,
    poc_source_text: str,
    claim_id: str,
    evidence_root: Path,
    timeout_seconds: int,
    output_bytes: int,
    sanitizer_flags: Sequence[str] = (),
    debug_flags: Sequence[str] = DEFAULT_DEBUG_FLAGS,
    synthesized_header: str | None = None,
    run_root: Path | None = None,
    execute_in_sandbox: bool = False,
) -> dict[str, Any]:
    """Compile, link with ASan/UBSan, and run both trigger and negative control in a locked-down sandbox."""
    guard_sandbox_command(
        (f"{CONTAINER_ROOT}/{scratch_directory}/repro_standalone",),
        execute_in_sandbox=execute_in_sandbox,
        stage="run",
        scratch_prefix=f"{CONTAINER_ROOT}/{scratch_directory}/",
    )
    san_flags = effective_sanitizer_flags(sanitizer_flags, run_root=run_root, build_unit_id=unit.build_unit_id)
    dbg_flags = tuple(debug_flags) if debug_flags else DEFAULT_DEBUG_FLAGS
    language = unit.command.language
    cwd = unit.command.working_directory
    source_name = source_file_name(answer, language)
    repro_name, repro_text, _cmd = render_slim_reproducer(
        claim_id=claim_id,
        answer=answer,
        language=language,
        source_name=source_name,
        facts=unit.command.facts(),
    )

    source_parent = PurePosixPath(unit.command.source).parent.as_posix()
    quote_dirs = (source_parent, ".") if source_parent not in ("", ".") else (".",)
    synth_name = "synthesized_decls.h" if synthesized_header else None
    names = Names(scratch_directory, source_name, synthesized_header=synth_name, quote_directories=quote_dirs)
    scratch_folder = workspace_root / scratch_directory
    scratch_folder.mkdir(parents=True, exist_ok=True)
    atomic_bytes(scratch_folder / source_name, poc_source_text.encode("utf-8"))
    atomic_bytes(scratch_folder / repro_name, repro_text.encode("utf-8"))
    if synthesized_header and synth_name:
        atomic_bytes(scratch_folder / synth_name, synthesized_header.encode("utf-8"))

    isolation_meta = {
        "network": "none",
        "cap_drop": ["ALL"],
        "no_new_privileges": True,
        "read_only_rootfs": True,
        "read_only_workspace": True,
        "scratch_tmpfs": "/tmp:rw,noexec,nosuid,size=256m",
        "timeout_seconds": timeout_seconds,
        "output_bytes": output_bytes,
        "host_execution": False,
    }
    scratch_prefix = f"{CONTAINER_ROOT}/{scratch_directory}/"
    base_flags = _base_compiler_flags(unit.command.argv, unit.command.source, names)
    not_repeated = dropped_options(unit.command.argv)
    synth_inc = ["-include", names.container(synth_name)] if synth_name else []

    target_obj = f"{scratch_prefix}target_san.o"
    repro_obj = f"{scratch_prefix}repro_standalone.o"
    binary_path = f"{scratch_prefix}repro_standalone"

    target_compile_argv = [
        *base_flags,
        *dbg_flags,
        *san_flags,
        "-c",
        "-o",
        target_obj,
        f"{CONTAINER_ROOT}/{unit.command.source}",
    ]
    repro_compile_argv = [
        *base_flags,
        *synth_inc,
        *dbg_flags,
        *san_flags,
        "-c",
        "-o",
        repro_obj,
        f"{scratch_prefix}{repro_name}",
    ]
    guard_command_against_poc_execution(target_compile_argv)
    guard_command_against_poc_execution(repro_compile_argv)

    compile_steps: list[dict[str, Any]] = []
    for step_label, argv in (("target_sanitized_object", target_compile_argv), ("repro_object", repro_compile_argv)):
        try:
            outcome = _invoke_sandbox(
                executor,
                argv,
                workspace=workspace_root,
                working_directory=cwd,
                environment={},
                timeout_seconds=timeout_seconds,
                evidence_root=evidence_root / step_label,
                read_only_workspace=False,
            )
        except (RuntimeError, TimeoutError, OSError, ValueError) as exc:
            return {
                "schema": SANDBOX_EXECUTION_SCHEMA,
                "claim_id": claim_id,
                "status": "unavailable",
                "reason": f"sandbox compile step {step_label} unavailable: {type(exc).__name__}"[:300],
                "crash_reproduced": False,
                "negative_control_passed": False,
                "sanitizer_flags": list(san_flags),
                "isolation": isolation_meta,
                "link_step": {"step": step_label, "exit_code": None, "timed_out": False, "error": str(exc)[:240]},
                "trigger": None,
                "negative_control": None,
            }
        step_rec = {
            "step": step_label,
            "exit_code": outcome.exit_code,
            "timed_out": bool(outcome.timed_out),
            "stderr_excerpt": _excerpt(outcome.stderr),
            "execution_receipt": _receipt_ref(run_root, outcome),
        }
        if not_repeated:
            step_rec["dropped_compiler_options"] = not_repeated
        compile_steps.append(step_rec)
        if outcome.timed_out or outcome.exit_code != 0:
            return {
                "schema": SANDBOX_EXECUTION_SCHEMA,
                "claim_id": claim_id,
                "status": "link_failed",
                "reason": f"sandbox compile step {step_label} failed (exit {outcome.exit_code})"[:300],
                "crash_reproduced": False,
                "negative_control_passed": False,
                "sanitizer_flags": list(san_flags),
                "isolation": isolation_meta,
                "link_step": step_rec,
                "compile_steps": compile_steps,
                "trigger": None,
                "negative_control": None,
            }

    extra_objs = _extra_link_objects(unit)
    link_argv = [
        unit.command.argv[0],
        *dbg_flags,
        *san_flags,
        repro_obj,
        target_obj,
        *extra_objs,
        "-o",
        binary_path,
    ]
    guard_sandbox_command(
        link_argv,
        execute_in_sandbox=execute_in_sandbox,
        stage="link",
        scratch_prefix=scratch_prefix,
    )
    try:
        link_outcome = _invoke_sandbox(
            executor,
            link_argv,
            workspace=workspace_root,
            working_directory=cwd,
            environment={},
            timeout_seconds=timeout_seconds,
            evidence_root=evidence_root / "link",
            read_only_workspace=False,
        )
    except (RuntimeError, TimeoutError, OSError, ValueError) as exc:
        return {
            "schema": SANDBOX_EXECUTION_SCHEMA,
            "claim_id": claim_id,
            "status": "unavailable",
            "reason": f"sandbox link unavailable: {type(exc).__name__}"[:300],
            "crash_reproduced": False,
            "negative_control_passed": False,
            "sanitizer_flags": list(san_flags),
            "isolation": isolation_meta,
            "link_step": {"step": "link", "exit_code": None, "timed_out": False, "error": str(exc)[:240]},
            "compile_steps": compile_steps,
            "trigger": None,
            "negative_control": None,
        }

    link_record = {
        "step": "link",
        "exit_code": link_outcome.exit_code,
        "timed_out": bool(link_outcome.timed_out),
        "stderr_excerpt": _excerpt(link_outcome.stderr),
        "execution_receipt": _receipt_ref(run_root, link_outcome),
    }
    if link_outcome.timed_out or link_outcome.exit_code != 0:
        return {
            "schema": SANDBOX_EXECUTION_SCHEMA,
            "claim_id": claim_id,
            "status": "link_failed",
            "reason": f"sandbox link exited {link_outcome.exit_code}"[:300],
            "crash_reproduced": False,
            "negative_control_passed": False,
            "sanitizer_flags": list(san_flags),
            "isolation": isolation_meta,
            "link_step": link_record,
            "compile_steps": compile_steps,
            "trigger": None,
            "negative_control": None,
        }

    trigger_argv = (binary_path,)
    control_argv = (binary_path, "--control")
    guard_sandbox_command(trigger_argv, execute_in_sandbox=execute_in_sandbox, stage="run", scratch_prefix=scratch_prefix)
    guard_sandbox_command(control_argv, execute_in_sandbox=execute_in_sandbox, stage="run", scratch_prefix=scratch_prefix)

    try:
        trig_outcome = _invoke_sandbox(
            executor,
            trigger_argv,
            workspace=workspace_root,
            working_directory=cwd,
            environment=SANDBOX_RUNTIME_ENV,
            timeout_seconds=timeout_seconds,
            evidence_root=evidence_root / "trigger",
            read_only_workspace=True,
        )
        ctrl_outcome = _invoke_sandbox(
            executor,
            control_argv,
            workspace=workspace_root,
            working_directory=cwd,
            environment=SANDBOX_RUNTIME_ENV,
            timeout_seconds=timeout_seconds,
            evidence_root=evidence_root / "control",
            read_only_workspace=True,
        )
    except (RuntimeError, TimeoutError, OSError, ValueError) as exc:
        return {
            "schema": SANDBOX_EXECUTION_SCHEMA,
            "claim_id": claim_id,
            "status": "unavailable",
            "reason": f"sandbox runtime unavailable: {type(exc).__name__}"[:300],
            "crash_reproduced": False,
            "negative_control_passed": False,
            "sanitizer_flags": list(san_flags),
            "isolation": isolation_meta,
            "link_step": link_record,
            "compile_steps": compile_steps,
            "trigger": None,
            "negative_control": None,
        }

    trigger_rec = {
        "entrypoint": answer.test_name,
        **classify_sandbox_stream(
            trig_outcome.exit_code, bool(trig_outcome.timed_out), trig_outcome.stdout, trig_outcome.stderr
        ),
        "execution_receipt": _receipt_ref(run_root, trig_outcome),
    }
    control_rec = {
        "entrypoint": answer.control_name,
        **classify_sandbox_stream(
            ctrl_outcome.exit_code, bool(ctrl_outcome.timed_out), ctrl_outcome.stdout, ctrl_outcome.stderr
        ),
        "execution_receipt": _receipt_ref(run_root, ctrl_outcome),
    }

    if trigger_rec["launch_error"] or control_rec["launch_error"]:
        status = "unavailable"
        reason = "sandbox container runtime could not launch the reproducer binary"
        negative_control_passed = False
        crash_reproduced = False
    else:
        negative_control_passed = bool(
            not control_rec["timed_out"]
            and control_rec["exit_code"] == 0
            and not control_rec["sanitizer_detected"]
        )
        crash_reproduced = bool(trigger_rec["crashed"] and negative_control_passed)
        if not negative_control_passed:
            status = "negative_control_failed"
            reason = (
                f"negative control {answer.control_name} did not exit cleanly "
                f"(exit={control_rec['exit_code']}, timed_out={control_rec['timed_out']})"
            )
        elif crash_reproduced:
            status = "reproduced"
            summary_note = f" ({trigger_rec['sanitizer_summary']})" if trigger_rec["sanitizer_summary"] else ""
            reason = f"trigger {answer.test_name} crashed/failed (exit={trigger_rec['exit_code']}){summary_note} and negative control passed"
        else:
            status = "not_reproduced"
            reason = (
                f"trigger {answer.test_name} did not reproduce a crash "
                f"(exit={trigger_rec['exit_code']}, timed_out={trigger_rec['timed_out']})"
            )

    return {
        "schema": SANDBOX_EXECUTION_SCHEMA,
        "claim_id": claim_id,
        "status": status,
        "reason": reason[:300],
        "crash_reproduced": crash_reproduced,
        "negative_control_passed": negative_control_passed,
        "sanitizer_flags": list(san_flags),
        "isolation": isolation_meta,
        "link_step": link_record,
        "compile_steps": compile_steps,
        "trigger": trigger_rec,
        "negative_control": control_rec,
    }


_INTERPRETER_BY_LANG = {
    "python": "python3",
    "javascript": "node",
    "ruby": "ruby",
    "php": "php",
    "java": "java",
}


def run_non_native_poc_sandbox(
    executor: Any,
    ws_file: WorkspaceSourceFile,
    *,
    scratch_parent: Path,
    scratch_directory: str,
    answer: WriterAnswer,
    poc_source_text: str,
    claim_id: str,
    evidence_root: Path,
    timeout_seconds: int,
    output_bytes: int,
    byte_limit: int,
    run_root: Path | None = None,
    execute_in_sandbox: bool = False,
) -> dict[str, Any]:
    """Run an interpreted non-native PoC trigger and negative control inside a read-only offline sandbox."""
    interpreter = _INTERPRETER_BY_LANG.get(ws_file.language)
    isolation_meta = {
        "network": "none",
        "cap_drop": ["ALL"],
        "no_new_privileges": True,
        "read_only_rootfs": True,
        "read_only_workspace": True,
        "scratch_tmpfs": "/tmp:rw,noexec,nosuid,size=256m",
        "timeout_seconds": timeout_seconds,
        "output_bytes": output_bytes,
        "host_execution": False,
    }
    scratch_prefix = f"{CONTAINER_ROOT}/{scratch_directory}/"
    if interpreter is None:
        guard_sandbox_command(
            ("python3", f"{scratch_prefix}repro_standalone.py"),
            execute_in_sandbox=execute_in_sandbox,
            stage="run",
            scratch_prefix=scratch_prefix,
        )
        return {
            "schema": SANDBOX_EXECUTION_SCHEMA,
            "claim_id": claim_id,
            "status": "unavailable",
            "reason": f"sandbox runtime adapter for {ws_file.language} is not configured",
            "crash_reproduced": False,
            "negative_control_passed": False,
            "sanitizer_flags": [],
            "isolation": isolation_meta,
            "link_step": None,
            "trigger": None,
            "negative_control": None,
        }

    work_root = scratch_parent / f"sandbox-{claim_id}"
    if work_root.exists():
        shutil.rmtree(work_root)
    try:
        work_root.mkdir(parents=True)
        total = 0
        for rel, _sha in sorted(ws_file.workspace_manifest.items()):
            data = workspace_bytes(ws_file.workspace, ws_file.workspace_manifest, rel, byte_limit=byte_limit - total)
            if data is None:
                raise ValueError("accepted workspace exceeds sandbox byte_limit")
            total += len(data)
            dest = work_root.joinpath(*PurePosixPath(rel).parts)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)

        source_name = source_file_name(answer, ws_file.language)
        repro_name, repro_text, _cmd = render_slim_reproducer(
            claim_id=claim_id,
            answer=answer,
            language=ws_file.language,
            source_name=source_name,
        )
        poc_dir = work_root / scratch_directory
        poc_dir.mkdir(parents=True, exist_ok=True)
        atomic_bytes(poc_dir / source_name, poc_source_text.encode("utf-8"))
        atomic_bytes(poc_dir / repro_name, repro_text.encode("utf-8"))

        script_container = f"{scratch_prefix}{repro_name}"
        trigger_argv = (interpreter, script_container)
        control_argv = (interpreter, script_container, "--control")
        guard_sandbox_command(trigger_argv, execute_in_sandbox=execute_in_sandbox, stage="run", scratch_prefix=scratch_prefix)
        guard_sandbox_command(control_argv, execute_in_sandbox=execute_in_sandbox, stage="run", scratch_prefix=scratch_prefix)

        env = {"PYTHONPATH": f"/workspace:{ CONTAINER_ROOT }/{scratch_directory}"} if ws_file.language == "python" else {}
        trig_outcome = _invoke_sandbox(
            executor,
            trigger_argv,
            workspace=work_root,
            working_directory=".",
            environment=env,
            timeout_seconds=timeout_seconds,
            evidence_root=evidence_root / "trigger",
            read_only_workspace=True,
        )
        ctrl_outcome = _invoke_sandbox(
            executor,
            control_argv,
            workspace=work_root,
            working_directory=".",
            environment=env,
            timeout_seconds=timeout_seconds,
            evidence_root=evidence_root / "control",
            read_only_workspace=True,
        )
    except PocExecutionBlockedByPolicyError:
        raise
    except (RuntimeError, TimeoutError, OSError, ValueError) as exc:
        return {
            "schema": SANDBOX_EXECUTION_SCHEMA,
            "claim_id": claim_id,
            "status": "unavailable",
            "reason": f"non-native sandbox execution unavailable: {type(exc).__name__}"[:300],
            "crash_reproduced": False,
            "negative_control_passed": False,
            "sanitizer_flags": [],
            "isolation": isolation_meta,
            "link_step": None,
            "trigger": None,
            "negative_control": None,
        }
    finally:
        shutil.rmtree(work_root, ignore_errors=True)

    trigger_rec = {
        "entrypoint": answer.test_name,
        **classify_sandbox_stream(
            trig_outcome.exit_code, bool(trig_outcome.timed_out), trig_outcome.stdout, trig_outcome.stderr
        ),
        "execution_receipt": _receipt_ref(run_root, trig_outcome),
    }
    control_rec = {
        "entrypoint": answer.control_name,
        **classify_sandbox_stream(
            ctrl_outcome.exit_code, bool(ctrl_outcome.timed_out), ctrl_outcome.stdout, ctrl_outcome.stderr
        ),
        "execution_receipt": _receipt_ref(run_root, ctrl_outcome),
    }
    negative_control_passed = bool(
        not control_rec["timed_out"] and control_rec["exit_code"] == 0 and not control_rec["sanitizer_detected"]
    )
    crash_reproduced = bool(trigger_rec["crashed"] and negative_control_passed)
    status = (
        "negative_control_failed"
        if not negative_control_passed
        else "reproduced"
        if crash_reproduced
        else "not_reproduced"
    )
    reason = (
        f"trigger {answer.test_name} failed (exit={trigger_rec['exit_code']}) and negative control passed"
        if crash_reproduced
        else f"negative control {answer.control_name} failed (exit={control_rec['exit_code']})"
        if not negative_control_passed
        else f"trigger {answer.test_name} exited {trigger_rec['exit_code']} without crash"
    )
    return {
        "schema": SANDBOX_EXECUTION_SCHEMA,
        "claim_id": claim_id,
        "status": status,
        "reason": reason[:300],
        "crash_reproduced": crash_reproduced,
        "negative_control_passed": negative_control_passed,
        "sanitizer_flags": [],
        "isolation": isolation_meta,
        "link_step": None,
        "trigger": trigger_rec,
        "negative_control": control_rec,
    }


def _copy_tree_for_sandbox(source_root: Path, destination: Path) -> None:
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source_root, destination, symlinks=False)


def verify_patch_stops_repro(
    *,
    run_root: Path,
    finding: Mapping[str, str],
    poc_source_ref: Mapping[str, str],
    poc_source_text: str,
    answer: WriterAnswer,
    build: BuildUnit,
    baseline_tree: Path,
    patched_tree: Path,
    sandbox_work_root: Path,
    evidence_root: Path,
    executor: Any,
    timeout_seconds: int,
    output_bytes: int,
    pre_patch_receipt: Mapping[str, Any] | None = None,
    synthesized_header: str | None = None,
    scratch_directory: str = ".appsec-poc",
    execute_in_sandbox: bool = False,
) -> dict[str, Any]:
    """Compile & run accepted PoC against isolated patched workspace copy and prove ``patch_stops_repro``."""
    claim_id = str(finding["claim_id"])
    sandbox_work_root.mkdir(parents=True, exist_ok=True)
    try:
        if pre_patch_receipt is not None and "crash_reproduced" in pre_patch_receipt:
            pre_patch = dict(pre_patch_receipt)
            pre_patch_basis = "poc_sandbox_receipt"
        else:
            baseline_copy = sandbox_work_root / "baseline"
            _copy_tree_for_sandbox(baseline_tree, baseline_copy)
            pre_patch = run_native_poc_sandbox(
                executor,
                build,
                workspace_root=baseline_copy,
                scratch_directory=scratch_directory,
                answer=answer,
                poc_source_text=poc_source_text,
                claim_id=claim_id,
                evidence_root=evidence_root / "pre_patch",
                timeout_seconds=timeout_seconds,
                output_bytes=output_bytes,
                synthesized_header=synthesized_header,
                run_root=run_root,
                execute_in_sandbox=execute_in_sandbox,
            )
            pre_patch_basis = "baseline_sandbox_replay"

        pre_patch_reproduced = bool(pre_patch.get("crash_reproduced"))

        patched_copy = sandbox_work_root / "patched"
        _copy_tree_for_sandbox(patched_tree, patched_copy)
        post_patch = run_native_poc_sandbox(
            executor,
            build,
            workspace_root=patched_copy,
            scratch_directory=scratch_directory,
            answer=answer,
            poc_source_text=poc_source_text,
            claim_id=claim_id,
            evidence_root=evidence_root / "post_patch",
            timeout_seconds=timeout_seconds,
            output_bytes=output_bytes,
            synthesized_header=synthesized_header,
            run_root=run_root,
            execute_in_sandbox=execute_in_sandbox,
        )
    finally:
        shutil.rmtree(sandbox_work_root, ignore_errors=True)

    post_trigger = post_patch.get("trigger") or {}
    post_neg = bool(post_patch.get("negative_control_passed"))
    post_clean = bool(
        post_patch.get("status") == "not_reproduced"
        and post_trigger.get("exit_code") == 0
        and not post_trigger.get("timed_out")
        and not post_trigger.get("crashed")
        and not post_trigger.get("sanitizer_detected")
        and post_neg
    )
    patch_stops_repro = bool(pre_patch_reproduced and post_clean)

    post_status = post_patch.get("status")
    if patch_stops_repro:
        status = "verified_fixed"
        reason = (
            "pre-patch PoC reproduced crash and post-patch trigger exited 0 cleanly with zero "
            "ASan/UBSan findings while negative control passed"
        )
    elif post_status == "reproduced" or post_trigger.get("crashed") or post_trigger.get("sanitizer_detected"):
        status = "repro_persists"
        summary_note = f" ({post_trigger.get('sanitizer_summary')})" if post_trigger.get("sanitizer_summary") else ""
        reason = f"post-patch trigger still crashed/failed (exit={post_trigger.get('exit_code')}){summary_note}"
    elif post_status == "negative_control_failed":
        status = "negative_control_failed"
        reason = "post-patch negative control failed in sandbox"
    elif post_status in {"link_failed", "unavailable"}:
        status = str(post_status)
        reason = str(post_patch.get("reason") or f"post-patch {post_status}")
    else:
        status = "pre_patch_not_reproduced"
        reason = "post-patch trigger ran cleanly, but pre-patch crash was not reproduced in sandbox"

    return {
        "schema": SANDBOX_REPRO_VALIDATION_SCHEMA,
        "run_id": run_root.name,
        "finding": dict(finding),
        "poc_source": dict(poc_source_ref),
        "status": status,
        "reason": reason[:300],
        "patch_stops_repro": patch_stops_repro,
        "pre_patch_crash_reproduced": pre_patch_reproduced,
        "pre_patch_basis": pre_patch_basis,
        "pre_patch": pre_patch,
        "post_patch": post_patch,
    }


__all__ = [
    "DEFAULT_DEBUG_FLAGS",
    "DEFAULT_SANITIZER_FLAGS",
    "SANDBOX_RUNTIME_ENV",
    "classify_sandbox_stream",
    "effective_sanitizer_flags",
    "run_native_poc_sandbox",
    "run_non_native_poc_sandbox",
    "verify_patch_stops_repro",
]
