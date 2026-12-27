"""One process that works for ``cpg_spill.read_in_processes``, which is the calling side.

``python -m ...reader_process SOCKET TASK_FILE TASK MEMORY`` limits its memory and reads the function to call from the task file. Then, for
each item, it receives an open file with the item in it, replaces it by the values and answers with their
number and the error, if there was one. It ends when the calling process closes the socket or ends.
"""
from __future__ import annotations

from multiprocessing.connection import Connection
import os
import signal
import socket
import sys

from appsec_review.jobs.job_code_graph_index.cpg_spill import decode_record, read_value, write_values
from appsec_review.retrieval.worker_process import packed_error


def limit_memory(limit: int) -> None:
    """From here on, more memory than this is a ``MemoryError``. Pages of mapped files do not count."""
    import resource

    hard = resource.getrlimit(resource.RLIMIT_DATA)[1]
    resource.setrlimit(resource.RLIMIT_DATA, (limit if hard == resource.RLIM_INFINITY else min(limit, hard), hard))


def serve(socket_fd: int, task_fd: int, task: int, memory_bytes: int) -> None:
    limit_memory(memory_bytes)
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # The calling process decides when reading stops.
    read = decode_record(read_value(task_fd, task))
    channel = socket.socket(fileno=socket_fd)
    answers = Connection(os.dup(socket_fd))
    while True:
        files = socket.recv_fds(channel, 1, 1)[1]
        if not files:
            return
        try:
            count, error = write_values(files[0], read)
        finally:
            os.close(files[0])
        answers.send((count, None if error is None else packed_error(error)))


if __name__ == "__main__":
    try:
        serve(*map(int, sys.argv[1:]))
    except (EOFError, ConnectionError):
        pass  # The calling process is gone.
