"""The names of the source files that a PDB has line numbers for, on the host and without a debugger."""

from __future__ import annotations

import mmap
import struct
from pathlib import Path

from ._container_export import Damaged, Msf, PdbError, PdbExport

_MOST_BYTES = 256 * 1024 * 1024


def source_names(path: Path) -> set[str]:
    """As the compiler wrote them, for all files that a linked function came from, headers too. ValueError if the PDB has no
    readable list."""
    try:
        with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            msf = Msf(data)
            names = msf.stream(PdbExport.name_table(msf.stream(1)))
            signature, version, length = struct.unpack("<3I", names.read(0, 12))
            if signature != 0xeffeeffe or version not in (1, 2) or length > _MOST_BYTES:
                raise ValueError("its table of names has an unknown format or is too large")
            return {name.decode("utf-8", "replace") for name in names.read(12, length).split(b"\0") if name}
    except (Damaged, PdbError, struct.error) as exc:
        raise ValueError(str(exc)) from exc


__all__ = ["source_names"]
