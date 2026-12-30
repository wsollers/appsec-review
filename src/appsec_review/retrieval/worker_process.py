"""The lookup helper process and the workers split off it; ``retrieval/workers.py`` is the calling side.

``python -m appsec_review.retrieval.worker_process FD`` opens one retrieval core, closes its SQLite
connections and then only splits off workers. Workers share the opened core's memory with the helper.
SQLite forbids using a connection across such a split, and a lock held by another thread would stay locked
in the new process, so the helper keeps no connection and only one thread. A worker answers one lookup at a
time on its own connections. Everything ends when the calling process ends.
"""

from __future__ import annotations

import ctypes
import gc
from importlib import import_module
from multiprocessing.connection import Connection
import os
from pathlib import Path
import pickle
import signal
import socket
import sqlite3
import sys
import time
import traceback
from types import MappingProxyType
from typing import Any, Mapping

IDLE_EXIT_S = 30.0  # An idle worker ends itself after this time, which gives its memory back.
EVENT_FLUSH_S = 1.0  # The longest time a worker keeps a finished lookup's log record.
MEMORY_REPORT_S = 5.0  # The least time between two readings of a worker's own memory.
CLOSE_GRACE_S = 15.0  # Workers still busy when their pool closes are killed after this time.
_PR_SET_PDEATHSIG = 1


def plain(value: Any) -> Any:
    """``value`` with read-only mappings turned into dictionaries, so that it can be sent to a process."""
    if isinstance(value, Mapping):
        return {key: plain(item) for key, item in value.items()}
    if type(value) in (list, tuple):
        return type(value)(plain(item) for item in value)
    return value


def packed(message: Any) -> bytes:
    try:
        return pickle.dumps(message, pickle.HIGHEST_PROTOCOL)
    except TypeError:  # Read-only mappings cannot be sent as they are.
        return pickle.dumps(plain(message), pickle.HIGHEST_PROTOCOL)


def resolve(name: str) -> Any:
    module, _, function = name.partition(":")
    return getattr(import_module(module), function)


def packed_error(error: BaseException) -> list[tuple[Any, ...]]:
    """An exception and its causes as (type, arguments, attributes), the outermost first."""
    chain: list[tuple[Any, ...]] = []
    current: BaseException | None = error
    while current is not None and len(chain) < 8:
        item = (type(current), current.args, dict(current.__dict__))
        try:
            pickle.loads(pickle.dumps(item))  # noqa: S301 - this process's own bytes
        except Exception:  # noqa: BLE001 - an exception that cannot be sent keeps its type name and text
            item = (RuntimeError, (f"{type(current).__name__}: {current}",), {})
        chain.append(item)
        current = current.__cause__
    return chain


def unpacked_error(chain: list[tuple[Any, ...]]) -> BaseException:
    cause: BaseException | None = None
    for kind, arguments, attributes in reversed(chain):
        error = kind.__new__(kind, *arguments)
        error.args = arguments
        error.__dict__.update(attributes)
        error.__cause__ = cause
        cause = error
    assert cause is not None
    return cause


def limit_memory(limit: int) -> None:
    """From here on, more memory than this is a ``MemoryError``. Pages of mapped files do not count."""
    import resource

    hard = resource.getrlimit(resource.RLIMIT_DATA)[1]
    resource.setrlimit(resource.RLIMIT_DATA, (limit if hard == resource.RLIM_INFINITY else min(limit, hard), hard))


def private_bytes() -> int | None:
    """Memory only this process uses, without the pages of index files, which the system can drop.

    ``SwapPss`` and not ``Swap``: the helper's pages, once swapped out, would count in full for every worker.
    """
    try:
        with open("/proc/self/smaps_rollup", encoding="ascii") as stream:
            return 1024 * sum(int(line.split()[1]) for line in stream if line.startswith(("Private_Dirty:", "SwapPss:")))
    except (OSError, ValueError):
        return None


def _single_threaded() -> bool:
    return len(os.listdir("/proc/self/task")) == 1


def open_retrieval_core(run_root: str, **options: Any) -> Any:
    """The default opener: a core on the whole index set, with its graph lookup ready."""
    from appsec_review.retrieval.core import RetrievalCore

    root = Path(run_root)
    core = RetrievalCore(root.parent, root.name, **options)
    try:
        core.prepare_graph_lookup()
    except BaseException:
        core.close()
        raise
    return core


def _facts(core: Any) -> dict[str, Any]:
    """What the calling process needs of the opened core to serve everything except lookups."""
    names = ("run_root", "run_id", "target_root", "limits", "graph_settings", "manifest", "manifest_sha256",
             "selection", "view_identity", "read_view_sha256", "mcp_session_id", "_cursor_key",
             "_legacy_dfd_withheld")
    return {**{name: getattr(core, name) for name in names},
            "indexes": {name: list(dict.__getitem__(core.indexes, name)) for name in core.indexes}}


def serve(control_fd: int) -> int:
    """Open the core, then split off a worker for every socket the calling process sends."""
    from appsec_review.storage.validation import validation_scope

    signal.signal(signal.SIGINT, signal.SIG_IGN)  # The calling process decides when lookups stop.
    control = Connection(control_fd)
    opener, options = control.recv()
    try:
        # The scope stays open: digests checked here hold for the workers, which compare every file's
        # identity again at each use.
        with validation_scope(Path(options["run_root"])):
            core = resolve(opener)(**options)
            core.warm_shard_digests()
            core.prepare_routes()
            facts = _facts(core)
            core.close()
            gc.collect()
            if any(isinstance(item, sqlite3.Connection) for item in gc.get_objects()):
                raise RuntimeError("the lookup helper still holds a SQLite connection")
            if not _single_threaded():
                raise RuntimeError("the lookup helper still has more than one thread")
            control.send_bytes(packed(("opened", facts)))
            del facts
            gc.collect()
            gc.freeze()
            return _split_off_workers(core, control)
    except (EOFError, BrokenPipeError):
        return 0
    except BaseException as error:  # noqa: BLE001 - the calling process raises it
        control.send(("failed", packed_error(error)))
        return 1


def _split_off_workers(core: Any, control: Connection) -> int:
    """Answer the numbered questions of the calling process; each answer repeats its question's number."""
    handles = socket.socket(fileno=os.dup(control.fileno()))
    alive: set[int] = set()
    statuses: dict[int, int] = {}  # Of workers that ended by themselves.
    while True:
        try:
            number, command, pid = control.recv()
        except EOFError:
            number, command, pid = 0, "close", 0
        if command == "split":
            _, descriptors, _, _ = socket.recv_fds(handles, 1, 1)
            helper = os.getpid()
            try:
                child = os.fork()
            except OSError:
                child = -1  # No room for another process now; the calling side asks again later.
            if child == 0:
                status = 1
                try:
                    handles.close()
                    control.close()
                    _work(core, Connection(descriptors[0]), helper)
                    status = 0
                except BaseException:  # noqa: BLE001 - a worker never returns into the helper's code
                    traceback.print_exc()
                finally:
                    sys.stderr.flush()
                    os._exit(status)
            os.close(descriptors[0])
            if child > 0:
                alive.add(child)
            control.send((number, child))
        elif command == "end":
            # A worker that is already ending keeps its own exit status.
            status = statuses.pop(pid, None)
            if pid in alive:
                os.kill(pid, signal.SIGKILL)
                status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
                alive.discard(pid)
            control.send((number, status))
        else:
            # The workers see the end of their own sockets, write their last log records and exit.
            failed = _wait_for(alive, time.monotonic() + CLOSE_GRACE_S)
            try:
                control.send((number, failed))
            except OSError:
                pass  # The calling process is gone.
            return 0
        for pid in sorted(alive):
            ended, status = os.waitpid(pid, os.WNOHANG)
            if ended:
                alive.discard(pid)
                statuses[pid] = os.waitstatus_to_exitcode(status)


def _wait_for(alive: set[int], until: float) -> int:
    """Wait for the workers, kill those still running at ``until``. Returns how many did not end by themselves."""
    failed = 0
    while alive:
        for pid in sorted(alive):
            late = time.monotonic() >= until
            if late:
                os.kill(pid, signal.SIGKILL)
            ended, status = os.waitpid(pid, 0 if late else os.WNOHANG)
            if ended:
                alive.discard(pid)
                failed += status != 0
        if alive:
            time.sleep(0.005)
    return failed


def _work(core: Any, calls: Connection, helper: int) -> None:
    from appsec_review.observability.events import sync_all
    from appsec_review.storage.lock import LockUnavailable

    ctypes.CDLL(None, use_errno=True).prctl(_PR_SET_PDEATHSIG, signal.SIGKILL)
    if os.getppid() != helper:
        return
    core.renew_connection_state()
    core.log.hold_lookups()
    last_used = time.monotonic()
    memory: int | None = None
    memory_read = 0.0
    while True:
        try:
            if not calls.poll(EVENT_FLUSH_S):
                try:
                    core.log.flush_lookups(EVENT_FLUSH_S)
                except LockUnavailable:
                    continue  # The records stay held for the next attempt.
                if time.monotonic() - last_used < IDLE_EXIT_S:
                    continue
                calls.send(("retired",))
                break
            request = calls.recv()
        except (EOFError, ConnectionError):
            break
        reply = _answer(core, request)
        now = time.monotonic()
        if memory is None or now - memory_read >= MEMORY_REPORT_S:
            memory, memory_read = private_bytes(), now
        try:
            held = core.log.flush_lookups(EVENT_FLUSH_S)
        except LockUnavailable:
            held = -1
        try:
            calls.send_bytes(packed(("answer", reply, held, memory)))
        except ConnectionError:
            break
        last_used = time.monotonic()
    core.close()
    core.log.flush_lookups()
    sync_all()


def _answer(core: Any, request: Mapping[str, Any]) -> dict[str, Any]:
    """Run one lookup as its caller would have run it, in the caller's name."""
    from appsec_review.observability.spans import OperationSpan, _ACTIVE
    from appsec_review.retrieval._query_work import _QUERY, _QueryWork
    from appsec_review.retrieval.core import _ACTIVE_MCP, _CALLER, _WORKER_WAIT_MS

    parent = _QueryWork(*request["parent"], core.clock(), {}) if request["parent"] else None
    span = OperationSpan("retrieval") if request["counted"] else None
    core.limits = request["limits"]
    values = ((_CALLER, MappingProxyType(request["caller"])), (_ACTIVE_MCP, request["invocation"]),
              (_QUERY, parent), (_ACTIVE, span), (_WORKER_WAIT_MS, request["waited_ms"]))
    tokens = [(variable, variable.set(value)) for variable, value in values]
    try:
        name = request["name"]
        if ":" in name:
            value = resolve(name)(core, *request["args"], **request["kwargs"])
        else:
            value = getattr(core, name)(*request["args"], **request["kwargs"])
        reply = {"value": value}
    except Exception as error:  # noqa: BLE001 - the caller gets the same exception
        error.add_note("In the lookup worker:\n" + "".join(traceback.format_tb(error.__traceback__)))
        reply = {"error": packed_error(error)}
    finally:
        for variable, token in reversed(tokens):
            variable.reset(token)
    if parent is not None:
        parent.considered.clear()
        reply["work"] = parent
    if span is not None:
        reply["counters"], reply["phases"] = span.counters, span.phases
    return reply


if __name__ == "__main__":
    # Leave without interpreter shutdown: freeing the opened core's millions of objects takes seconds.
    code = serve(int(sys.argv[1]))
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(code)
