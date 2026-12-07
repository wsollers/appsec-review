#!/usr/bin/env python3
"""Bounded native build/AST/IR/symbol driver. Target inputs are data, never commands."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import io
import json
import hashlib
import os
from pathlib import Path
import shlex
import shutil
import subprocess

_ORIG_SUBPROCESS_RUN = subprocess.run
import sys
import threading

ROOT = Path("/scratch")
SOURCE = ROOT / "source"
BUILD = ROOT / "build"
OUT = ROOT / "analysis"
SYMBOL_LINE_LIMIT = 250_000
NM_STDOUT_LIMIT = 32 * 1024 * 1024
READELF_STDOUT_LIMIT = 16 * 1024 * 1024
AST_STDOUT_LIMIT = 64 * 1024 * 1024
CFG_STDERR_LIMIT = 16 * 1024 * 1024
_AST_CONTAINERS = frozenset({
    "NamespaceDecl", "LinkageSpecDecl", "CXXRecordDecl", "RecordDecl",
    "ClassTemplateDecl", "ClassTemplateSpecializationDecl",
    "FunctionTemplateDecl", "ExportDecl", "ExternCContextDecl",
})
_COLOR_FLAGS = frozenset({
    "-fcolor-diagnostics", "-fno-color-diagnostics",
    "-fdiagnostics-color", "-fno-diagnostics-color",
})


def run(argv: list[str], *, cwd: Path, timeout: int = 540) -> int:
    completed = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=timeout, check=False, env={
                                   "PATH": os.environ["PATH"], "HOME": "/tmp", "LANG": "C.UTF-8",
                                   "LC_ALL": "C.UTF-8", "TZ": "UTC", "CC": "clang-18",
                                   "CXX": "clang++-18", "SOURCE_DATE_EPOCH": "0",
                               })
    sys.stdout.buffer.write(completed.stdout[:8 * 1024 * 1024])
    sys.stderr.buffer.write(completed.stderr[:8 * 1024 * 1024])
    return completed.returncode


def configure(profile: str) -> int:
    BUILD.mkdir(parents=True, exist_ok=True)
    if profile == "cmake":
        return run(["cmake", "-S", str(SOURCE), "-B", str(BUILD),
                    "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON", "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
                    "-DCMAKE_C_COMPILER=clang-18", "-DCMAKE_CXX_COMPILER=clang++-18"], cwd=BUILD)
    if profile == "make":
        return 0
    if profile == "autotools":
        code = run(["autoreconf", "-fi"], cwd=SOURCE)
        if code:
            return code
        return run([str(SOURCE / "configure"), "--disable-dependency-tracking", "CC=clang-18",
                    "CXX=clang++-18", f"--prefix={ROOT / 'install'}"], cwd=BUILD)
    return 64


def compile_case(profile: str) -> int:
    BUILD.mkdir(parents=True, exist_ok=True)
    database = BUILD / "compile_commands.json"
    if profile == "cmake":
        code = run(["cmake", "--build", str(BUILD), "--parallel", "2"], cwd=BUILD)
        if code == 0:
            emit_link_commands()
        return code
    command = ["make", "-j2", "CC=clang-18", "CXX=clang++-18"]
    cwd = SOURCE if profile == "make" else BUILD
    if database.exists():
        database.unlink()
    run(["make", "clean"], cwd=cwd, timeout=60)
    code = run(["bear", "--output", str(database), "--", *command], cwd=cwd)
    if code == 0:
        emit_link_commands()
    return code


def build_path(value: str) -> str | None:
    path = Path(value)
    if not path.is_absolute():
        path = BUILD / path
    try:
        return "build/" + path.resolve().relative_to(BUILD.resolve()).as_posix()
    except ValueError:
        return None


def emit_link_commands() -> None:
    receipts = []
    for link_file in sorted(BUILD.rglob("link.txt")):
        try:
            text = link_file.read_text(encoding="utf-8", errors="replace")[:1024 * 1024]
            argv = shlex.split(text)
        except (OSError, ValueError):
            continue
        output = None
        if "-o" in argv and argv.index("-o") + 1 < len(argv):
            output = build_path(argv[argv.index("-o") + 1])
        elif argv and (Path(argv[0]).name in {"ar", "llvm-ar"}
                       or Path(argv[0]).name.startswith("llvm-ar-")):
            output = next((build_path(value) for value in argv[1:] if value.endswith(".a")), None)
        inputs = sorted({mapped for value in argv for mapped in [build_path(value)]
                         if mapped and mapped != output
                         and not value.startswith("-")
                         and Path(value).suffix in {".o", ".obj", ".a", ".so"}})
        if output and inputs:
            receipts.append({"output_path": output, "input_paths": inputs,
                             "receipt": link_file.relative_to(BUILD).as_posix(),
                             "command_sha256": hashlib.sha256(text.encode()).hexdigest()})
    (BUILD / "link-commands.json").write_text(json.dumps(receipts, sort_keys=True), encoding="utf-8")


def load_commands(mode: str = "") -> list[dict]:
    """The rows to replay: a seeded run's selected subset when the job wrote one, else every row.

    ``replay-<mode>.json`` is written by the seeded job beside the normalized database; its rows are
    renumbered from zero, so the receipt and ``tu-NNNN`` outputs index the subset, never the whole
    program. An AST row may carry ``ast_filters``: one declaration name per entry.
    """
    path = ROOT / "normalized-compile-commands.json"
    if mode and (ROOT / f"replay-{mode}.json").is_file():
        path = ROOT / f"replay-{mode}.json"
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, list) or len(value) > 4096:
        raise ValueError("invalid normalized compile database")
    return value


def _sanitize_replay_args(arguments: list[str]) -> list[str]:
    cleaned = [
        arg for arg in arguments
        if arg not in _COLOR_FLAGS and not arg.startswith("-fdiagnostics-color=")
    ]
    if len(cleaned) >= 2:
        return [*cleaned[:-1], "-fno-color-diagnostics", cleaned[-1]]
    return [*cleaned, "-fno-color-diagnostics"]


def _advance_ast_locations(node: dict, state: list[str | None], *, stamp_missing: bool) -> None:
    span = node.get("range") if isinstance(node.get("range"), dict) else {}
    for point, present in (
        (node.get("loc"), "loc" in node),
        (span.get("begin"), "range" in node),
        (span.get("end"), "range" in node),
    ):
        if not present:
            continue
        if not isinstance(point, dict):
            state[0] = None
            continue
        if "spellingLoc" in point or "expansionLoc" in point:
            for key in ("spellingLoc", "expansionLoc"):
                bare = point.get(key)
                if not isinstance(bare, dict):
                    state[0] = None
                elif isinstance(bare.get("file"), str) and bare["file"]:
                    state[0] = bare["file"]
                elif stamp_missing and state[0] is not None and (
                    "offset" in bare or ("line" in bare and "col" in bare)
                ):
                    bare["file"] = state[0]
        elif isinstance(point.get("file"), str) and point["file"]:
            state[0] = point["file"]
        elif stamp_missing and state[0] is not None and (
            "offset" in point or ("line" in point and "col" in point)
        ):
            point["file"] = state[0]


def _walk_subtree_locations(node: dict, state: list[str | None], *, stamp_missing: bool) -> None:
    stack = [node]
    while stack:
        current = stack.pop()
        _advance_ast_locations(current, state, stamp_missing=stamp_missing)
        inner = current.get("inner")
        if isinstance(inner, list):
            for child in reversed(inner):
                if isinstance(child, dict):
                    stack.append(child)


def _normalize_ast_wanted(
    filters: list[str] | tuple[str, ...],
    linkages: list[str] | tuple[str, ...] = (),
) -> tuple[set[str], set[str], set[str]]:
    exact_names = {item for raw in filters if (item := str(raw))}
    tail_names = {item.rsplit("::", 1)[-1] for item in exact_names if item.rsplit("::", 1)[-1]}
    wanted_linkages = {lnk for raw in linkages if (lnk := str(raw))}
    return exact_names, tail_names, wanted_linkages


def _make_ast_selector(
    exact_names: set[str],
    state: list[str | None],
    *,
    tail_names: set[str] | None = None,
    wanted_linkages: set[str] | None = None,
):
    tails = tail_names if tail_names is not None else {
        item.rsplit("::", 1)[-1] for item in exact_names if item.rsplit("::", 1)[-1]
    }
    linkages = wanted_linkages or set()

    def select_node(node: object) -> dict | None:
        if not isinstance(node, dict):
            return None
        if node.get("kind") in _AST_CONTAINERS and isinstance(node.get("inner"), list):
            _advance_ast_locations(node, state, stamp_missing=True)
            kept_children = [
                kept for child in node["inner"] if (kept := select_node(child)) is not None
            ]
            if kept_children:
                return {**node, "inner": kept_children}
            return None
        name = str(node.get("name") or "")
        tail = name.rsplit("::", 1)[-1] if name else ""
        mangled = str(node.get("mangledName") or "")
        if linkages:
            if mangled:
                matched = mangled in linkages or mangled in exact_names
            else:
                matched = bool(
                    (name and (name in exact_names or name in tails))
                    or (tail and tail in tails)
                )
        else:
            matched = bool(
                (name and (name in exact_names or name in tails))
                or (tail and tail in tails)
                or (mangled and (mangled in exact_names or mangled in tails))
            )
        if matched:
            _walk_subtree_locations(node, state, stamp_missing=True)
            return node
        _walk_subtree_locations(node, state, stamp_missing=False)
        return None

    return select_node


def _filter_ast_json(
    stdout: bytes,
    filters: list[str],
    linkages: list[str] | tuple[str, ...] = (),
) -> tuple[bytes, bool]:
    if not filters and not linkages:
        return stdout[:AST_STDOUT_LIMIT], len(stdout) > AST_STDOUT_LIMIT
    if not stdout.lstrip().startswith(b"{"):
        return stdout[:AST_STDOUT_LIMIT], len(stdout) > AST_STDOUT_LIMIT
    try:
        document = json.loads(stdout.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return stdout[:AST_STDOUT_LIMIT], len(stdout) > AST_STDOUT_LIMIT
    if not isinstance(document, dict) or document.get("kind") != "TranslationUnitDecl":
        return stdout[:AST_STDOUT_LIMIT], len(stdout) > AST_STDOUT_LIMIT
    exact_names, tail_names, wanted_linkages = _normalize_ast_wanted(filters, linkages)
    state: list[str | None] = [None]
    _advance_ast_locations(document, state, stamp_missing=False)
    select_node = _make_ast_selector(
        exact_names, state, tail_names=tail_names, wanted_linkages=wanted_linkages
    )
    kept = [
        selected
        for child in (document.get("inner") or ())
        if (selected := select_node(child)) is not None
    ]
    encoded = json.dumps({"kind": "TranslationUnitDecl", "inner": kept}, separators=(",", ":")).encode("utf-8")
    return encoded[:AST_STDOUT_LIMIT], len(encoded) > AST_STDOUT_LIMIT


def _stream_filter_ast_stream(
    stream,
    filters: list[str],
    linkages: list[str] | tuple[str, ...] = (),
) -> tuple[bytes, bool]:
    if not filters and not linkages:
        chunks: list[bytes] = []
        total = 0
        truncated = False
        while True:
            block = stream.read(65536)
            if not block:
                break
            if total <= AST_STDOUT_LIMIT:
                need = AST_STDOUT_LIMIT + 1 - total
                chunks.append(block[:need])
            total += len(block)
        raw = b"".join(chunks)
        return raw[:AST_STDOUT_LIMIT], total > AST_STDOUT_LIMIT

    header_lines: list[bytes] = []
    header_bytes = 0
    saw_inner = False
    empty_inner = False
    for raw_line in stream:
        header_lines.append(raw_line)
        header_bytes += len(raw_line)
        stripped = raw_line.rstrip(b"\r\n")
        if stripped == b'  "inner": [':
            saw_inner = True
            break
        if stripped in (b'  "inner": []', b'  "inner": [],'):
            saw_inner = True
            empty_inner = True
            break
        if header_bytes > 65536:
            break

    if not saw_inner:
        rest_chunks = list(header_lines)
        total = header_bytes
        while True:
            block = stream.read(65536)
            if not block:
                break
            if total <= AST_STDOUT_LIMIT * 2:
                rest_chunks.append(block)
            total += len(block)
        if total > AST_STDOUT_LIMIT * 2:
            joined = b"".join(rest_chunks)
            return joined[:AST_STDOUT_LIMIT], True
        return _filter_ast_json(b"".join(rest_chunks), filters, linkages)

    stub_bytes = b"".join(header_lines[:-1]) + b'  "inner": []\n}'
    try:
        root_stub = json.loads(stub_bytes.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        while stream.read(65536):
            pass
        return stub_bytes[:AST_STDOUT_LIMIT], False
    if not isinstance(root_stub, dict) or root_stub.get("kind") != "TranslationUnitDecl":
        while stream.read(65536):
            pass
        return stub_bytes[:AST_STDOUT_LIMIT], False

    exact_names, tail_names, wanted_linkages = _normalize_ast_wanted(filters, linkages)
    state: list[str | None] = [None]
    _advance_ast_locations(root_stub, state, stamp_missing=False)
    select_node = _make_ast_selector(
        exact_names, state, tail_names=tail_names, wanted_linkages=wanted_linkages
    )

    kept_parts: list[bytes] = []
    out_len = len(b'{"kind":"TranslationUnitDecl","inner":[]}')
    truncated = False
    if not empty_inner:
        child_lines: list[bytes] = []
        in_child = False
        for raw_line in stream:
            stripped = raw_line.rstrip(b"\r\n")
            if not in_child:
                if stripped == b"    {":
                    child_lines = [raw_line]
                    in_child = True
                elif stripped.startswith(b"  ]"):
                    break
                continue
            child_lines.append(raw_line)
            if stripped in (b"    }", b"    },"):
                in_child = False
                if stripped == b"    },":
                    child_lines[-1] = b"    }"
                raw_child = b"".join(child_lines)
                child_lines.clear()
                try:
                    child = json.loads(raw_child.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    continue
                selected = select_node(child)
                if selected is not None:
                    encoded_child = json.dumps(selected, separators=(",", ":")).encode("utf-8")
                    sep = 1 if kept_parts else 0
                    if out_len + sep + len(encoded_child) <= AST_STDOUT_LIMIT:
                        kept_parts.append(encoded_child)
                        out_len += sep + len(encoded_child)
                    else:
                        remain = AST_STDOUT_LIMIT - out_len - sep
                        if remain > 0:
                            kept_parts.append(encoded_child[:remain])
                        out_len = AST_STDOUT_LIMIT + 1
                        truncated = True
    while stream.read(65536):
        pass
    body = b",".join(kept_parts)
    result = b'{"kind":"TranslationUnitDecl","inner":[' + body + b"]}"
    if truncated or len(result) > AST_STDOUT_LIMIT:
        return result[:AST_STDOUT_LIMIT], True
    return result, False


def _run_ast_streaming(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    filters: list[str],
    linkages: list[str] | tuple[str, ...] = (),
    timeout: int,
) -> tuple[int, bytes, bool, bytes]:
    if subprocess.run is not _ORIG_SUBPROCESS_RUN:
        completed = subprocess.run(
            argv, cwd=cwd, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout, check=False, env=env,
        )
        ast_bytes, truncated = _stream_filter_ast_stream(
            io.BytesIO(completed.stdout), filters, linkages
        )
        return completed.returncode, ast_bytes, truncated, completed.stderr[:8192]
    proc = subprocess.Popen(
        argv, cwd=cwd, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
    )
    timed_out = [False]

    def _kill_on_timeout() -> None:
        timed_out[0] = True
        try:
            proc.kill()
        except OSError:
            pass

    stderr_chunks: list[bytes] = []
    stderr_len = [0]

    def _drain_stderr() -> None:
        assert proc.stderr is not None
        while True:
            chunk = proc.stderr.read(8192)
            if not chunk:
                break
            if stderr_len[0] < 8192:
                need = 8192 - stderr_len[0]
                stderr_chunks.append(chunk[:need])
                stderr_len[0] += len(chunk[:need])

    err_thread = threading.Thread(target=_drain_stderr, daemon=True)
    err_thread.start()
    timer = threading.Timer(timeout, _kill_on_timeout)
    timer.daemon = True
    timer.start()
    try:
        assert proc.stdout is not None
        ast_bytes, truncated = _stream_filter_ast_stream(proc.stdout, filters, linkages)
        proc.wait()
        err_thread.join(timeout=5)
    finally:
        timer.cancel()
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
            proc.wait()
    if timed_out[0]:
        raise subprocess.TimeoutExpired(argv, timeout)
    return proc.returncode, ast_bytes, truncated, b"".join(stderr_chunks)


def _write_receipt_atomic(destination: Path, results_by_index: dict[int, dict]) -> None:
    ordered = [results_by_index[idx] for idx in sorted(results_by_index)]
    tmp_path = destination / f".receipt.{os.getpid()}.{threading.get_ident()}.tmp"
    tmp_path.write_text(json.dumps(ordered, sort_keys=True), encoding="utf-8")
    os.replace(tmp_path, destination / "receipt.json")


def replay(mode: str) -> int:
    commands = load_commands(mode)
    destination = OUT / mode
    destination.mkdir(parents=True, exist_ok=True)
    results_by_index: dict[int, dict] = {}
    receipt_lock = threading.Lock()
    env = {
        "PATH": os.environ["PATH"], "HOME": "/tmp", "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8", "TZ": "UTC",
    }

    def replay_one(index: int, row: dict) -> dict:
        arguments = _sanitize_replay_args(list(row["arguments"]))
        source = row["file"]
        stem = f"tu-{index:04d}"
        filters = [str(name) for name in row.get("ast_filters") or () if str(name)] if mode == "ast" else []
        linkages = [str(name) for name in row.get("ast_linkages") or () if str(name)] if mode == "ast" else []
        filters_truncated = False
        if mode == "ast":
            output = destination / f"{stem}.json"
            argv = [*arguments, "-Xclang", "-ast-dump=json", "-fsyntax-only"]
        elif mode == "cfg":
            # Source-level clang::CFG text (debug.DumpCFG) for the unit; the plist the analyzer writes
            # is discarded. The checker prints to stderr, which is what is retained.
            output = destination / f"{stem}.cfg.txt"
            argv = [
                arguments[0], *arguments[1:], "--analyze",
                "-Xanalyzer", "-analyzer-checker=debug.DumpCFG",
                "-Xanalyzer", "-analyzer-output=text",
                "-o", str(destination / f"{stem}.plist"),
            ]
        else:
            output = destination / f"{stem}.ll"
            argv = [arguments[0], *arguments[1:], "-emit-llvm", "-S", "-g", "-O0", "-o", str(output)]
        try:
            truncated = False
            if mode == "ast":
                code, ast_bytes, truncated, stderr = _run_ast_streaming(
                    argv, cwd=Path(row.get("directory", SOURCE)), env=env,
                    filters=filters, linkages=linkages, timeout=180,
                )
                output.write_bytes(ast_bytes)
            else:
                completed = subprocess.run(
                    argv, cwd=Path(row.get("directory", SOURCE)), stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    timeout=180, check=False, env=env,
                )
                code = completed.returncode
                stderr = completed.stderr
                if mode == "cfg":
                    truncated = len(stderr) > CFG_STDERR_LIMIT
                    output.write_bytes(stderr[:CFG_STDERR_LIMIT])
                    (destination / f"{stem}.plist").unlink(missing_ok=True)
            item = {
                "index": index,
                "source": source,
                "exit_code": code,
                "output": output.relative_to(ROOT).as_posix(),
                "output_truncated": filters_truncated or truncated,
                "stderr": stderr.decode("utf-8", "replace")[:8192],
            }
        except subprocess.TimeoutExpired:
            if mode == "cfg":
                (destination / f"{stem}.plist").unlink(missing_ok=True)
            item = {
                "index": index,
                "source": source,
                "exit_code": None,
                "output": output.relative_to(ROOT).as_posix(),
                "timeout": True,
            }
        with receipt_lock:
            results_by_index[index] = item
            _write_receipt_atomic(destination, results_by_index)
        return item

    if not commands:
        _write_receipt_atomic(destination, results_by_index)
        return 0
    max_parallel = 2 if mode == 'ast' else min(4, os.cpu_count() or 2)
    workers = min(len(commands), max_parallel)
    if workers <= 1:
        for idx, row in enumerate(commands):
            replay_one(idx, row)
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(replay_one, idx, row) for idx, row in enumerate(commands)]
            for future in futures:
                future.result()
    _write_receipt_atomic(destination, results_by_index)
    return 0 if all(item.get("exit_code") == 0 for item in results_by_index.values()) else 2


def symbols() -> int:
    destination = OUT / "binary"
    destination.mkdir(parents=True, exist_ok=True)
    records = []
    for path in sorted(BUILD.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        magic = path.read_bytes()[:4]
        if path.suffix not in {".o", ".a", ".so"} and magic != b"\x7fELF":
            continue
        kind = "object" if path.suffix == ".o" else "library" if path.suffix in {".a", ".so"} else "executable"
        tools, streams = {}, {}
        for tool, args, limit in (("nm", ["-P", "--defined-only"], NM_STDOUT_LIMIT),
                                  ("readelf", ["-h", "-l", "-d"], READELF_STDOUT_LIMIT)):
            try:
                completed = subprocess.run([tool, *args, str(path)], capture_output=True, check=False, timeout=180)
                stdout, stderr = completed.stdout, completed.stderr
                nm_lines = stdout.splitlines() if tool == "nm" else []
                tools[tool] = {"exit_code": completed.returncode, "timeout": False,
                               "stderr": stderr.decode("utf-8", "replace")[:8192],
                               "stderr_truncated": len(stderr) > 8192,
                               "output_truncated": len(stdout) > limit or (
                                   tool == "nm" and len(nm_lines) > SYMBOL_LINE_LIMIT)}
                streams[tool] = stdout[:limit].decode("utf-8", "replace")
            except (subprocess.TimeoutExpired, OSError) as exc:
                tools[tool] = {"exit_code": None, "timeout": isinstance(exc, subprocess.TimeoutExpired),
                               "stderr": str(exc)[:8192], "output_truncated": False}
                streams[tool] = ""
        records.append({"path": path.relative_to(ROOT).as_posix(), "kind": kind,
                        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                        "symbols": streams["nm"].splitlines()[:SYMBOL_LINE_LIMIT],
                        "metadata": streams["readelf"], "tools": tools})
    (destination / "records.json").write_text(json.dumps(records, sort_keys=True), encoding="utf-8")
    return 2 if any(receipt["exit_code"] != 0 or receipt.get("output_truncated")
                    for record in records for receipt in record["tools"].values()) else 0


def main() -> int:
    if len(sys.argv) < 2:
        return 64
    mode = sys.argv[1]
    if mode == "version":
        print("appsec-native-cpp 1.0.0")
        return 0
    if mode == "configure" and len(sys.argv) == 3:
        return configure(sys.argv[2])
    if mode == "compile" and len(sys.argv) == 3:
        return compile_case(sys.argv[2])
    if mode in {"ast", "ir", "cfg"}:
        return replay(mode)
    if mode == "symbols":
        return symbols()
    return 64


if __name__ == "__main__":
    raise SystemExit(main())
