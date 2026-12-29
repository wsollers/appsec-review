"""Normalize one scope in its own Python process, so scopes can use more than one core.

The child is started from scratch rather than forked: the step process runs a thread pool, and a
fork could copy a lock that another thread holds. The request and the reply are pickles on private
pipes between the two processes; neither touches the disk.
"""
from __future__ import annotations

from collections.abc import Mapping
import ctypes
import json
import os
from pathlib import Path
import pickle
import signal
import subprocess
import sys
import traceback
from typing import Any

_PR_SET_PDEATHSIG = 1
_CHILD_OOM_SCORE_ADJ = "500"
_STDERR_TAIL_CHARS = 2000


def restore_source_digests(output: Mapping[str, Any], neutralized: Mapping[str, tuple[str, str]]) -> None:
    """Replace each prepared input's digest with the digest of the original source file."""
    for record in output.get("records", ()) if neutralized else ():
        if isinstance(record, dict) and record.get("path") in neutralized:
            prepared_sha256, original_sha256 = neutralized[record["path"]]
            if record.get("sha256") != prepared_sha256:
                raise ValueError("Tree-sitter output file digest does not match prepared input")
            record["sha256"] = original_sha256


def normalize_in_process(
    *,
    output_path: Path,
    neutralized: Mapping[str, tuple[str, str]],
    cfg_limits: tuple[int | None, int | None, int | None],
    arguments: Mapping[str, Any],
) -> tuple[Mapping[str, Any], Any, Mapping[str, Any]]:
    """Run ``normalize_scope(**arguments)`` on an already validated parser output in a new process."""
    request = pickle.dumps({
        "output_path": str(output_path),
        "neutralized": dict(neutralized),
        "cfg_limits": cfg_limits,
        "arguments": dict(arguments),
    })
    completed = subprocess.run(
        [sys.executable, "-m", __name__], input=request, capture_output=True, check=False)
    if completed.returncode == -signal.SIGKILL:
        # The existing fault guard retries the step with one worker after a MemoryError.
        raise MemoryError("Tree-sitter normalization process was killed")
    if completed.returncode != 0:
        tail = completed.stderr.decode("utf-8", "replace")[-_STDERR_TAIL_CHARS:]
        raise RuntimeError(f"Tree-sitter normalization process exited {completed.returncode}: {tail}")
    succeeded, value = pickle.loads(completed.stdout)
    if not succeeded:
        raise value
    return value


def _follow_parent() -> None:
    """Stop with the parent, and be the process the kernel picks when memory runs out."""
    try:
        ctypes.CDLL(None).prctl(_PR_SET_PDEATHSIG, signal.SIGKILL)
        Path("/proc/self/oom_score_adj").write_text(_CHILD_OOM_SCORE_ADJ, encoding="ascii")
    except (AttributeError, OSError):
        pass


def _portable(exc: BaseException) -> BaseException:
    exc.add_note("In the Tree-sitter normalization process:\n" + traceback.format_exc())
    try:
        pickle.loads(pickle.dumps(exc))
        return exc
    except Exception:
        return RuntimeError(f"{type(exc).__name__}: {exc}")


def _main() -> int:
    _follow_parent()
    reply = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)  # A stray print must not corrupt the reply.
    request = pickle.load(sys.stdin.buffer)

    from .cfg import cfg_limits_context
    from .normalize import normalize_scope

    arguments = request["arguments"]
    functions, blocks, edges = request["cfg_limits"]
    try:
        with open(request["output_path"], "rb") as stream:
            output = json.load(stream)
        # A reused parser output still names the scope that first produced it.
        output["scope_id"] = arguments["scope"].scope_id
        restore_source_digests(output, request["neutralized"])
        with cfg_limits_context(max_functions_per_file=functions, max_blocks_per_function=blocks,
                                max_edges_per_function=edges):
            result = (True, normalize_scope(container_output=output, **arguments))
        payload = pickle.dumps(result)
    except Exception as exc:
        payload = pickle.dumps((False, _portable(exc)))
    with reply:
        reply.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
