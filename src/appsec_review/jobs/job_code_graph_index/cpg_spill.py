"""Disk-backed containers that keep the alternate CPG build independent of target size.

Everything here is private scratch state of one build. Records are pickled rather than encoded as
JSON so a record read back compares equal to the one written, tuples included. Nothing in this
module is published: a scratch file is unlinked as soon as it is open, so closing it, or the end of
the process however it ends, frees its space.
"""
from __future__ import annotations

import mmap
import os
import pickle
import socket
import struct
import subprocess
import sys
import tempfile
from array import array
from collections import OrderedDict, deque
from collections.abc import Callable, Generator, Iterable, Iterator, Mapping, Sequence
from itertools import accumulate, islice
from multiprocessing.connection import Connection
from pathlib import Path
from typing import Any

from appsec_review.retrieval.worker_process import packed, unpacked_error
from appsec_review.runtime import host_sizing

# A handle fits an unsigned 64-bit array slot: 64 GiB per file, 256 MiB per value.
_LENGTH_BITS = 28
_LENGTH_MASK = (1 << _LENGTH_BITS) - 1
_OFFSET_LIMIT = 1 << (64 - _LENGTH_BITS)
_FRAME = struct.Struct("<HI")
_VALUE_LENGTH = struct.Struct("<Q")
_WRITE_BUFFER_BYTES = 4 * 1024 * 1024
_BUCKET_BUFFER_BYTES = 32 * 1024 * 1024
_LIVE_RECORD_LIMIT = 16_384
_LIVE_BYTE_LIMIT = 32 * 1024 * 1024
_READ_RUN_BYTES = 1024 * 1024
_READ_GAP_BYTES = 4096
_READER_MODULE = "appsec_review.jobs.job_code_graph_index.reader_process"
_READER_CHECK_S = 1.0


def _dumps(value: Any) -> bytes:
    return pickle.dumps(value, protocol=5)


def encode_record(value: Any) -> bytes:
    """Encode a value as :meth:`LoggedList.append` does."""
    return _dumps(value)


def decode_record(raw: bytes) -> Any:
    """Decode a record this module encoded."""
    return pickle.loads(raw)  # noqa: S301 - only bytes this build wrote to a private file


def read_value(fd: int, handle: int) -> bytes:
    """One flushed value of a :class:`SpillFile`, from its open file."""
    offset, length = handle >> _LENGTH_BITS, handle & _LENGTH_MASK
    parts: list[bytes] = []
    while length:
        part = os.pread(fd, length, offset)
        if not part:
            raise OSError("alternate CPG scratch file is truncated")
        parts.append(part)
        offset += len(part)
        length -= len(part)
    return parts[0] if len(parts) == 1 else b"".join(parts)


class SpillFile:
    """Append-only private file; a handle packs the offset and length of one value."""

    def __init__(self, directory: Path):
        self._fd, path = tempfile.mkstemp(prefix=".scratch-", dir=directory)
        os.unlink(path)
        self._flushed = 0
        self._pending = bytearray()

    def append(self, data: bytes | bytearray) -> int:
        offset = self._flushed + len(self._pending)
        if len(data) > _LENGTH_MASK or offset >= _OFFSET_LIMIT:
            raise ValueError("alternate CPG scratch file limit exceeded")
        self._pending += data
        if len(self._pending) >= _WRITE_BUFFER_BYTES:
            self.flush()
        return (offset << _LENGTH_BITS) | len(data)

    def flush(self) -> None:
        view = memoryview(self._pending)
        while view:
            view = view[os.write(self._fd, view):]
        self._flushed += len(self._pending)
        self._pending = bytearray()

    def read(self, handle: int) -> bytes:
        offset, length = handle >> _LENGTH_BITS, handle & _LENGTH_MASK
        if offset >= self._flushed:
            start = offset - self._flushed
            return bytes(self._pending[start:start + length])
        return read_value(self._fd, handle)

    def read_many(self, handles: Iterable[int]) -> Iterator[bytes]:
        """The values of ``handles`` in the given order; neighbours in the file share one read."""
        run: list[int] = []
        start = end = 0
        for handle in handles:
            offset, length = handle >> _LENGTH_BITS, handle & _LENGTH_MASK
            if run and not (0 <= offset - end <= _READ_GAP_BYTES and offset + length - start <= _READ_RUN_BYTES):
                yield from self._read_run(start, end, run)
                run = []
            if not run:
                start = offset
            run.append(handle)
            end = offset + length
        if run:
            yield from self._read_run(start, end, run)

    def _read_run(self, start: int, end: int, handles: list[int]) -> Iterator[bytes]:
        if end > self._flushed:
            self.flush()
        data = self.read((start << _LENGTH_BITS) | (end - start))
        for handle in handles:
            position = (handle >> _LENGTH_BITS) - start
            yield data[position:position + (handle & _LENGTH_MASK)]

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1

    def __del__(self) -> None:
        if getattr(self, "_fd", -1) >= 0:
            self.close()


class ValueLog:
    """Immutable values addressed by handle, with a small cache of decoded ones."""

    def __init__(self, file: SpillFile, *, cached: int = 4096):
        self._file = file
        self._cached = cached
        self._cache: OrderedDict[int, Any] = OrderedDict()

    def append(self, value: Any) -> int:
        return self._file.append(_dumps(value))

    def get(self, handle: int) -> Any:
        if handle in self._cache:
            self._cache.move_to_end(handle)
            return self._cache[handle]
        value = decode_record(self._file.read(handle))
        self._cache[handle] = value
        if len(self._cache) > self._cached:
            self._cache.popitem(last=False)
        return value


class LoggedList(Sequence[Any]):
    """An append-only list whose items live in the scratch file."""

    def __init__(self, file: SpillFile, values: Iterable[Any] = ()):
        self._file = file
        self._handles = array("Q")
        self.extend(values)

    def append(self, value: Any) -> None:
        self._handles.append(self._file.append(_dumps(value)))

    def append_raw(self, raw: bytes) -> None:
        """Append a value that :func:`encode_record` encoded."""
        self._handles.append(self._file.append(raw))

    def extend(self, values: Iterable[Any]) -> None:
        for value in values:
            self.append(value)

    def __len__(self) -> int:
        return len(self._handles)

    def __getitem__(self, index: Any) -> Any:
        if isinstance(index, slice):
            return [self[position] for position in range(*index.indices(len(self)))]
        return decode_record(self._file.read(self._handles[index]))

    def __iter__(self) -> Iterator[Any]:
        """Every item in order. The list must not change meanwhile."""
        for raw in self._file.read_many(self._handles):
            yield decode_record(raw)


class RecordStore:
    """Insertion-ordered ``id -> record`` mapping whose records may live on disk.

    A returned record is the live object, so callers may mutate it as they would with a dict.
    Records leave memory only inside :meth:`checkpoint`; a caller must not keep a reference to a
    record across a checkpoint and then mutate it.
    """

    def __init__(self, file: SpillFile):
        self._file = file
        self._handles: dict[str, int] = {}
        self._live: dict[str, Any] = {}
        self._loaded: dict[str, bytes] = {}
        self._loaded_bytes = 0

    def __contains__(self, key: object) -> bool:
        return key in self._handles

    def __len__(self) -> int:
        return len(self._handles)

    def __iter__(self) -> Iterator[str]:
        return iter(self._handles)

    def __getitem__(self, key: str) -> Any:
        record = self._live.get(key)
        if record is None:
            raw = self._file.read(self._handles[key])
            record = decode_record(raw)
            self._live[key] = record
            self._loaded[key] = raw
            self._loaded_bytes += len(raw)
        return record

    def get(self, key: str, default: Any = None) -> Any:
        return self[key] if key in self._handles else default

    def __setitem__(self, key: str, record: Any) -> None:
        self._handles.setdefault(key, -1)
        self._live[key] = record

    def checkpoint(self) -> None:
        """Write the older half of the live records out when the cache is over its bound."""
        if len(self._live) > _LIVE_RECORD_LIMIT or self._loaded_bytes > _LIVE_BYTE_LIMIT:
            self._evict((len(self._live) + 1) // 2)

    def _evict(self, count: int) -> None:
        for key in list(self._live)[:count]:
            raw = _dumps(self._live.pop(key))
            previous = self._loaded.pop(key, None)
            if previous is not None:
                self._loaded_bytes -= len(previous)
            if raw != previous:
                self._handles[key] = self._file.append(raw)

    def items(self) -> Iterator[tuple[str, Any]]:
        """Every record in insertion order, for reading only: a record from disk does not become live.

        The store must not change meanwhile.
        """
        stored = self._file.read_many(handle for key, handle in self._handles.items() if key not in self._live)
        for key in self._handles:
            record = self._live.get(key)
            yield key, decode_record(next(stored)) if record is None else record

    def raw_items(self) -> Iterator[tuple[str, bytes]]:
        """Every record in insertion order, still encoded. The store must not change meanwhile."""
        self._evict(len(self._live))
        yield from zip(self._handles, self._file.read_many(self._handles.values()), strict=True)


def id_bucket(key: str) -> str:
    """Prefix of a digest identity; bucket order agrees with identity order."""
    return key[:key.rindex(":") + 3]


def framed_records(records: Iterable[tuple[str, bytes]], bucket: Callable[[str], str]) -> dict[str, bytes]:
    """Keys and encoded records as the bytes a :class:`BucketSpill` stores, so another process can prepare them."""
    framed: dict[str, list[bytes]] = {}
    for key, raw in records:
        name = key.encode("utf-8")
        framed.setdefault(bucket(key), []).extend((_FRAME.pack(len(name), len(raw)), name, raw))
    return {name: b"".join(parts) for name, parts in framed.items()}


class BucketSpill:
    """Keyed records written in any order and read back in key order, one bucket at a time.

    ``bucket`` must return a prefix of the key, and no returned prefix may start another one.
    Repeated keys come back in the order they were added.
    """

    def __init__(self, file: SpillFile, bucket: Callable[[str], str] = id_bucket):
        self._file = file
        self._bucket = bucket
        self._buffers: dict[str, bytearray] = {}
        self._buffered = 0
        self._extents: dict[str, list[int]] = {}

    def add(self, key: str, record: Any) -> None:
        self.add_raw(key, _dumps(record))

    def add_raw(self, key: str, raw: bytes) -> None:
        name = key.encode("utf-8")
        buffer = self._buffers.setdefault(self._bucket(key), bytearray())
        buffer += _FRAME.pack(len(name), len(raw))
        buffer += name
        buffer += raw
        self._buffered += _FRAME.size + len(name) + len(raw)
        if self._buffered >= _BUCKET_BUFFER_BYTES:
            self._flush()

    def add_framed(self, framed: Mapping[str, bytes]) -> None:
        """Add what :func:`framed_records` made with the same ``bucket``, as if each record were added in order."""
        for bucket, frames in framed.items():
            self._buffers.setdefault(bucket, bytearray()).extend(frames)
            self._buffered += len(frames)
        if self._buffered >= _BUCKET_BUFFER_BYTES:
            self._flush()

    def _flush(self) -> None:
        for bucket, buffer in self._buffers.items():
            self._extents.setdefault(bucket, []).append(self._file.append(buffer))
        self._buffers.clear()
        self._buffered = 0

    def items(self) -> Iterator[tuple[str, int, bytes]]:
        """Yield ``(key, handle, encoded record)`` in key order."""
        self._flush()
        for bucket in sorted(self._extents):
            entries: list[tuple[str, int, bytes]] = []
            for extent in self._extents[bucket]:
                base = extent >> _LENGTH_BITS
                data = self._file.read(extent)
                position = 0
                while position < len(data):
                    key_length, value_length = _FRAME.unpack_from(data, position)
                    start = position + _FRAME.size
                    middle = start + key_length
                    position = middle + value_length
                    entries.append((
                        data[start:middle].decode("utf-8"),
                        ((base + middle) << _LENGTH_BITS) | value_length,
                        data[middle:position],
                    ))
            entries.sort(key=lambda entry: entry[0])
            yield from entries


class DigestTable:
    """A small number for each 16-byte digest, in a scratch file that every process of the build maps.

    The entries are sorted, and ``_ends`` holds where those with the same first two bytes end, so a lookup
    searches a few hundred bytes. A pickled table names the open file: the process that uses it must have
    inherited the file (``read_in_processes(..., inherited=...)``).
    """

    _ENTRY = 17

    def __init__(self, file: SpillFile, values: Mapping[bytes, int]):
        counts = [0] * 65536
        for key in values:
            counts[key[0] << 8 | key[1]] += self._ENTRY
        self._ends = array("Q", accumulate(counts))
        self._start = file.append(b"") >> _LENGTH_BITS
        for key in sorted(values):
            file.append(key + bytes((values[key],)))
        file.flush()
        self._fd = file._fd
        self._data: mmap.mmap | None = None

    def __getstate__(self) -> dict[str, Any]:
        return {**self.__dict__, "_data": None}

    def get(self, key: bytes) -> int | None:
        prefix = key[0] << 8 | key[1]
        first = position = self._start + (self._ends[prefix - 1] if prefix else 0)
        end = self._start + self._ends[prefix]
        if first == end:
            return None
        if self._data is None:
            self._data = mmap.mmap(self._fd, 0, access=mmap.ACCESS_READ)
        while (position := self._data.find(key, position, end)) >= 0:
            if (position - first) % self._ENTRY == 0:
                return self._data[position + 16]
            position += 1
        return None


class SortedRecords(Sequence[Any]):
    """Read-only identity-ordered records of a finished graph.

    Iteration decodes one record at a time. Indexing exists for diagnostics and small graphs only;
    it walks from the start.
    """

    def __init__(self, file: SpillFile, spill: BucketSpill):
        self._file = file
        self._spill = spill
        self._count: int | None = None

    def raw_items(self) -> Iterator[tuple[str, int, bytes]]:
        count = 0
        previous: str | None = None
        for key, handle, raw in self._spill.items():
            if previous is not None and key <= previous:
                raise ValueError("alternate CPG scratch records repeat or are out of order")
            previous = key
            count += 1
            yield key, handle, raw
        self._count = count

    def read(self, handle: int) -> Any:
        return decode_record(self._file.read(handle))

    def __iter__(self) -> Iterator[Any]:
        for _key, _handle, raw in self.raw_items():
            yield decode_record(raw)

    def __len__(self) -> int:
        if self._count is None:
            for _ in self.raw_items():
                pass
        assert self._count is not None
        return self._count

    def __getitem__(self, index: Any) -> Any:
        if isinstance(index, slice):
            return list(self)[index]
        position = index + len(self) if index < 0 else index
        for offset, record in enumerate(self):
            if offset == position:
                return record
        raise IndexError(index)


class SpillArea:
    """The scratch files of one build, kept in the file system of ``directory``."""

    def __init__(self, directory: Path):
        self.directory = Path(directory)
        self._files: list[SpillFile] = []

    def file(self) -> SpillFile:
        opened = SpillFile(self.directory)
        self._files.append(opened)
        return opened

    def close(self) -> None:
        for opened in self._files:
            opened.close()
        self._files.clear()

    def __enter__(self) -> SpillArea:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def write_values(fd: int, read: Callable[[Any], Iterable[Any]]) -> tuple[int, Exception | None]:
    """In the reading process: replace the item in the file by its values. Returns their number and what stopped it."""
    count = 0
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        with open(fd, "rb", closefd=False) as source:
            item = decode_record(source.read())
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        with open(fd, "wb", buffering=_WRITE_BUFFER_BYTES, closefd=False) as out:
            for value in read(item):
                raw = _dumps(value)
                out.write(_VALUE_LENGTH.pack(len(raw)))
                out.write(raw)
                count += 1
    except Exception as exc:  # noqa: BLE001 - raised again in the calling process
        return count, exc
    return count, None


class _TooLittleMemory(Exception):
    """The process reached its memory limit with this item."""


class _Reader:
    """A new Python process that reads one item at a time.

    It is started as a new program, not split off this one, so it does not matter which locks the other
    threads of this process hold at that moment: none of them exists in the new process.
    """

    def __init__(self, task_fd: int, task: int, memory_bytes: int, inherited: tuple[int, ...] = ()):
        self._socket, theirs = socket.socketpair()
        self._answers = Connection(os.dup(self._socket.fileno()))
        try:
            with theirs:
                self._process = subprocess.Popen(
                    [sys.executable, "-m", _READER_MODULE, str(theirs.fileno()), str(task_fd), str(task),
                     str(memory_bytes)],
                    stdin=subprocess.DEVNULL, pass_fds=(theirs.fileno(), task_fd, *inherited))
        except BaseException:
            self._socket.close()
            self._answers.close()
            raise

    def start(self, item: Any, file: SpillFile) -> None:
        # Through the file and not the socket: a process that is still starting would keep this one waiting.
        with open(file._fd, "wb", closefd=False) as out:
            out.write(packed(item))
        try:
            socket.send_fds(self._socket, [b"f"], [file._fd])
        except ConnectionError:
            raise self._ended() from None

    def values(self, file: SpillFile) -> Iterator[Any]:
        try:
            # The end of the process is looked for as well: a process another thread split off meanwhile may
            # hold a copy of the socket, and then the socket does not report the end.
            while not self._answers.poll(_READER_CHECK_S):
                if self._process.poll() is not None and not self._answers.poll(0):
                    raise EOFError
            count, error = self._answers.recv()
        except (EOFError, OSError):
            raise self._ended() from None
        # The file position is shared with the process that wrote the file.
        os.lseek(file._fd, 0, os.SEEK_SET)
        with open(file._fd, "rb", buffering=_WRITE_BUFFER_BYTES, closefd=False) as source:
            for _ in range(count):
                # A length before each value: unpickling from the file itself copies its whole buffer every time.
                length = _VALUE_LENGTH.unpack(source.read(_VALUE_LENGTH.size))[0]
                yield decode_record(source.read(length))
        if error is not None:
            raised = unpacked_error(error)
            if isinstance(raised, MemoryError):
                raise _TooLittleMemory from raised
            raise raised

    def _ended(self) -> RuntimeError:
        try:
            self._process.wait(_READER_CHECK_S)  # It has closed its socket; its own exit code follows.
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()
        return RuntimeError(f"helper process ended without a result (exit code {self._process.returncode})")

    def close(self) -> None:
        """End the process at once; everything it had to give is already in the files."""
        self._socket.close()
        self._answers.close()
        self._process.kill()
        self._process.wait()


def no_reader_processes() -> str | None:
    """Why this system cannot read in several processes, or None if it can."""
    if os.name != "posix" or not hasattr(socket, "send_fds"):
        return "this system cannot hand an open file to another process"
    return None


def read_in_processes(read: Callable[[Any], Iterable[Any]], items: Iterable[Any], area: SpillArea,
                      *, workers: int, pool: str, inherited: Iterable[SpillFile] = ()) -> Generator[Any, None, None]:
    """Every value of ``read(item)`` for each item, in the order a plain loop would give them.

    Up to ``workers`` processes read ahead, one item each, and leave their values in a private file,
    so memory does not grow with an item. An exception of ``read`` is raised here in its place.
    ``read`` and the items are pickled: ``read`` is a module's function or a ``partial`` of one. The processes
    also have the ``inherited`` files open, under the same descriptors.

    No process can hold more memory than ``host_sizing`` planned for it, so together they stay within the
    plan. This process reads an item that needs more, as it would without the others; the record of
    ``pool`` in the pipeline log says so.
    """
    memory_bytes = host_sizing.READER_PROCESSES.worker_bytes
    running: deque[tuple[_Reader, SpillFile, Any]] = deque()
    readers: list[_Reader] = []
    remaining = iter(items)
    shared = tuple(file._fd for file in inherited)

    def start_next(reader: _Reader | None) -> None:
        for item in remaining:
            if reader is None:
                reader = _Reader(task_file._fd, task, memory_bytes, shared)
                readers.append(reader)
            file = area.file()
            running.append((reader, file, item))
            reader.start(item, file)
            return

    task_file = area.file()
    try:
        task = task_file.append(_dumps(read))
        task_file.flush()
        for _ in range(workers):
            start_next(None)
        while running:
            reader, file, item = running[0]
            given = 0
            try:
                for value in reader.values(file):
                    given += 1
                    yield value
            except _TooLittleMemory:
                host_sizing.one_worker(
                    pool, host_sizing.READER_PROCESSES, 1,
                    f"an item needs more than the {memory_bytes >> 20} MiB one process may use")
                yield from islice(read(item), given, None)
            running.popleft()
            file.close()
            start_next(reader)
    finally:
        for _reader, file, _item in running:
            file.close()
        task_file.close()
        for reader in readers:
            reader.close()
