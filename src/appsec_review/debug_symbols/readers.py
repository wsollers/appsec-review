"""Offline, bounded DWARF/native-PDB extraction.

Production uses a receipt-bound container exporter. The host runner and explicit
executable pins remain a bounded seam for isolated reader tests and tooling.
"""
from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
import math
import mmap
from pathlib import Path
import queue
import subprocess
import threading
import time
from typing import Any, Mapping, Protocol, Sequence

from appsec_review.config.compiler_target import CompilerTarget
from appsec_review.debug_symbols.contract import (
    Extraction, RetainedDump, SymbolIntegrityError, selected_path,
)
from appsec_review.debug_symbols._reader_binary import ReaderFailure, pdb_identity, pe, verify_elf


_DEFAULTS = {
    "max_input_bytes": 536_870_912,
    "max_output_bytes": 268_435_456,
    "max_dump_bytes": 2_147_483_648,
    "max_records": 750_000,
    "max_depth": 128,
    "timeout_seconds": 900,
}

_COMPACT_JSON_ENCODER = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"))


def record_to_dict(record: Any) -> dict[str, Any]:
    src = record.source
    return {
        "key": record.key,
        "kind": record.kind.value,
        "name": record.name,
        "ranges": [{"start": iv.start, "end": iv.end} for iv in record.ranges],
        "source": (
            None
            if src is None
            else {
                "path": src.path,
                "line": src.line,
                "column": src.column,
                "checksum": src.checksum,
                "checksum_kind": src.checksum_kind,
            }
        ),
        "parent_key": record.parent_key,
        "data": dict(record.data) if record.data else {},
    }


class SymbolExporter(Protocol):
    identity: str

    def __call__(self, name: str, arguments: Sequence[str], source: Path, *,
                 timeout_seconds: float, max_output_bytes: int) -> RetainedDump | bytes: ...


def _limits(settings: Mapping[str, Any]) -> dict[str, int | float]:
    result = {}
    for name, default in _DEFAULTS.items():
        value = settings.get(name, default)
        if (type(value) not in (int, float) or not math.isfinite(value) or value <= 0
                or (name != "timeout_seconds" and type(value) is not int)):
            raise ValueError(f"invalid debug-symbol reader setting: {name}")
        result[name] = value
    if result["max_depth"] > 256:
        raise ValueError("debug-symbol max_depth cannot exceed parser safety ceiling 256")
    # Set by the job, not by configuration: this pair's share of the total record limit.
    budget = settings.get("record_budget", result["max_records"])
    if type(budget) is not int or budget <= 0:
        raise ValueError("invalid debug-symbol record budget")
    result["record_budget"] = min(budget, result["max_records"])
    return result


def _read(path: Path, maximum: int) -> bytes:
    try:
        if path.stat().st_size > maximum:
            raise ReaderFailure("input_limit")
        with path.open("rb") as stream:
            data = stream.read(maximum + 1)
    except OSError as error:
        raise ReaderFailure("input_unavailable") from error
    if len(data) > maximum:
        raise ReaderFailure("input_limit")
    return data


def _mapped(path: Path, maximum: int, use):
    """Apply an identity reader without loading a file that can be hundreds of megabytes."""
    try:
        with path.open("rb") as stream:
            size = path.stat().st_size
            if size > maximum:
                raise ReaderFailure("input_limit")
            if not size:
                return use(b"")
            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
                return use(data)
    except OSError as error:
        raise ReaderFailure("input_unavailable") from error


def _digest(path: Path, maximum: int) -> str:
    try:
        if path.stat().st_size > maximum:
            raise ReaderFailure("input_limit")
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError as error:
        raise ReaderFailure("input_unavailable") from error


def pairing_identity(path: Path, settings: Mapping[str, Any], *, debug: bool) -> tuple[bytes, int] | None:
    """The GUID and age that an image names or a PDB holds; None when it cannot be read."""
    limits = _limits(settings)
    maximum, rows = limits["max_input_bytes"], limits["max_records"]
    try:
        if debug:
            return _mapped(Path(path), maximum, lambda data: pdb_identity(data, rows))
        image = _mapped(Path(path), maximum, lambda data: pe(data, rows))
        return image.guid, image.age
    except (ReaderFailure, ValueError):
        return None


def _retained_bytes(dump: RetainedDump) -> bytes:
    data = dump.path.read_bytes()
    if hashlib.sha256(data).hexdigest() != dump.sha256:
        raise SymbolIntegrityError("debug-symbol retained export changed")
    return data


def _tool(settings: Mapping[str, Any], name: str) -> Path:
    tools = settings.get("tools", {})
    spec = tools.get(name) if isinstance(tools, Mapping) else None
    if not isinstance(spec, Mapping) or not spec.get("path"):
        raise ReaderFailure("tool_unavailable")
    if not isinstance(spec["path"], str):
        raise ReaderFailure("tool_identity_unpinned")
    digest, path = spec.get("sha256"), Path(spec["path"])
    if (not path.is_absolute() or not isinstance(digest, str) or len(digest) != 64
            or any(c not in "0123456789abcdef" for c in digest)):
        raise ReaderFailure("tool_identity_unpinned")
    try:
        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError as error:
        raise ReaderFailure("tool_unavailable") from error
    if actual != digest:
        raise ReaderFailure("tool_identity_mismatch")
    return path


def _run(argv: list[str], *, timeout_seconds: float, max_output_bytes: int) -> bytes:
    """Drain a bounded pipe without communicate()'s unbounded output allocation."""
    messages: queue.Queue[bytes | None] = queue.Queue(maxsize=4)
    stopped = threading.Event()
    try:
        process = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            shell=False,
        )
    except OSError as error:
        raise ReaderFailure("tool_unavailable") from error

    def drain():
        try:
            while not stopped.is_set():
                chunk = process.stdout.read(65536)
                if not chunk:
                    break
                while not stopped.is_set():
                    try:
                        messages.put(chunk, timeout=0.05)
                        break
                    except queue.Full:
                        pass
        finally:
            while not stopped.is_set():
                try:
                    messages.put(None, timeout=0.05)
                    break
                except queue.Full:
                    pass

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    end = time.monotonic() + timeout_seconds
    output = bytearray()
    try:
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise ReaderFailure("tool_timeout")
            try:
                chunk = messages.get(timeout=min(remaining, 0.1))
            except queue.Empty:
                continue
            if chunk is None:
                break
            if len(output) + len(chunk) > max_output_bytes:
                raise ReaderFailure("output_limit")
            output.extend(chunk)
        try:
            code = process.wait(timeout=max(0.001, end - time.monotonic()))
        except subprocess.TimeoutExpired as error:
            raise ReaderFailure("tool_timeout") from error
        if code:
            raise ReaderFailure("tool_failed")
        return bytes(output)
    finally:
        stopped.set()
        if process.poll() is None:
            process.kill()
            process.wait()
        reader.join(timeout=1)
        process.stdout.close()


def extract_symbols(
    binary: Path, debug_file: Path | None, *, target: CompilerTarget,
    settings: Mapping[str, Any], runner=None, exporter: SymbolExporter | None = None,
) -> Extraction:
    """Verify content and pairing before extracting; failures never publish partial records.

    A PDB that reaches a record, output or time bound is not a failure: its complete records are
    kept with that limit as a gap.
    """
    selected_path(target)
    limits = _limits(settings)
    name = "llvm_dwarfdump" if target is CompilerTarget.CLANG else "native_pdb"
    # The DWARF parser streams its dump; the PDB parser holds the whole dump in memory.
    dump_limit = limits["max_dump_bytes" if target is CompilerTarget.CLANG else "max_output_bytes"]
    started = time.monotonic()
    try:
        format_gaps = set()
        maximum = limits["max_input_bytes"]
        if target is CompilerTarget.CLANG:
            image = _read(Path(binary), maximum)
            debug = _read(Path(debug_file), maximum) if debug_file is not None else None
            elf_image = verify_elf(image, debug, limits["max_records"])
            if ".debug_types" in elf_image.sections or ".zdebug_types" in elf_image.sections:
                format_gaps.add("dwarf_type_units_unavailable")
            exporter_input = Path(debug_file) if debug is not None else Path(binary)
            args = ["--debug-info", "--debug-line", "--debug-ranges", "--debug-rnglists"]
        else:
            rows = limits["max_records"]
            pe_image = _mapped(Path(binary), maximum, lambda data: pe(data, rows))
            if debug_file is None:
                raise ReaderFailure("pdb_missing")
            exporter_input = Path(debug_file)
            if (_mapped(exporter_input, maximum, lambda data: pdb_identity(data, rows))
                    != (pe_image.guid, pe_image.age)):
                raise ReaderFailure("pdb_identity_mismatch")
            identities = [_digest(path, maximum) for path in (Path(binary), exporter_input)]
            args = ["--max-records", str(limits["record_budget"])]
        if exporter is not None:
            output = exporter(name, args, exporter_input.resolve(),
                              timeout_seconds=limits["timeout_seconds"],
                              max_output_bytes=dump_limit)
            started = time.monotonic()
        else:
            executable = _tool(settings, name)
            output = (runner or _run)(
                [str(executable), *args, str(exporter_input.resolve())],
                timeout_seconds=limits["timeout_seconds"],
                max_output_bytes=dump_limit,
            )
        if isinstance(output, str):
            output = output.encode("utf-8")
        if not isinstance(output, (bytes, RetainedDump)):
            raise ReaderFailure("malformed_tool_output")
        if (len(output) if isinstance(output, bytes) else output.size_bytes) > dump_limit:
            raise ReaderFailure("output_limit")
        if time.monotonic() - started > limits["timeout_seconds"]:
            raise ReaderFailure("tool_timeout")
        if target is CompilerTarget.CLANG:
            from appsec_review.debug_symbols._reader_dwarf import parse_dwarf
            if isinstance(output, RetainedDump):
                with output.path.open("rb") as stream:
                    records, gaps = parse_dwarf(stream, limits, expected_sha256=output.sha256)
            else:
                records, gaps = parse_dwarf(output.decode("utf-8", "strict"), limits)
        else:
            from appsec_review.debug_symbols._reader_pdb import parse_pdb
            if isinstance(output, RetainedDump):
                output = _retained_bytes(output)
            records, gaps = parse_pdb(
                output, pe_image, {**limits, "max_records": limits["record_budget"]})
        gaps.update(format_gaps)
        if time.monotonic() - started > limits["timeout_seconds"]:
            raise ReaderFailure("tool_timeout")
        if len(records) > limits["max_records"]:
            raise ReaderFailure("record_limit")
        # Reject observed input drift before publishing records.
        if target is CompilerTarget.CLANG:
            encode_json = _COMPACT_JSON_ENCODER.encode
            encoded_bytes = 0
            for record in records:
                encoded_bytes += len(encode_json(record_to_dict(record)).encode("utf-8")) + 1
                if encoded_bytes > limits["max_output_bytes"]:
                    raise ReaderFailure("output_limit")
            if _read(Path(binary), maximum) != image:
                raise ReaderFailure("input_identity_changed")
            if debug_file is not None and _read(Path(debug_file), maximum) != debug:
                raise ReaderFailure("input_identity_changed")
        # parse_pdb already kept its records inside both limits.
        elif [_digest(path, maximum) for path in (Path(binary), exporter_input)] != identities:
            raise ReaderFailure("input_identity_changed")
        if exporter is None:
            _tool(settings, name)
        if time.monotonic() - started > limits["timeout_seconds"]:
            raise ReaderFailure("tool_timeout")
        return Extraction(tuple(records), tuple(sorted(set(gaps))),
                          exporter.identity if exporter is not None else name)
    except SymbolIntegrityError:
        raise
    except ReaderFailure as error:
        detail = () if error.detail is None else (f"{error.gap}: {error.detail}",)
        return Extraction((), (error.gap, *detail), name)
    except (UnicodeError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError):
        return Extraction((), ("malformed_tool_output",), name)
    except (subprocess.TimeoutExpired, TimeoutError):
        return Extraction((), ("tool_timeout",), name)
    except subprocess.CalledProcessError:
        return Extraction((), ("tool_failed",), name)
