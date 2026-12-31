"""Which linked binaries of a Windows script build are read, with which PDB and for which CodeQL database.

All of it comes from what the build recorded and from the files themselves. In doubt a binary is left out and named.
"""

from __future__ import annotations

import mmap
import ntpath
import struct
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from appsec_review.config.linked_binary_index import LinkedBinarySettings
from appsec_review.debug_symbols.pdb_sources import source_names
from appsec_review.debug_symbols.readers import pairing_identity
from appsec_review.jobs.build_outcome import build_succeeded
from appsec_review.jobs.windows_script_receipts import is_windows_script_receipt
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.storage.shared import safe_path

NO_PDB = "it names no PDB, or the build has no PDB of the same link"
MANY_PDBS = "the build has several different PDBs of the same link"
UNREADABLE = "its debug record or its PDB's list of source files can't be read"
FOREIGN = "its PDB names no source file of the reviewed build"
SAME_LINK = "it is another copy of a binary that is read"
NOT_CHOSEN = "the setting binaries doesn't name it"
OVER_MAX_BINARIES = "there are more than max_binaries, and larger ones go first"
OUT_OF_TIME = "total_timeout_seconds was over before its turn"
# The build's own files, which can be larger than those that the debug-symbol job extracts. They are mapped, not read.
_LIMITS = {"max_input_bytes": 1 << 40}
_NAMED = 10


@dataclass(frozen=True, slots=True)
class Product:
    name: str      # in the build's workspace
    path: Path
    sha256: str
    size: int

    @property
    def file_name(self) -> str:
        return PurePosixPath(self.name).name


@dataclass(frozen=True, slots=True)
class Binary:
    image: Product
    symbols: Product
    database: str    # the id that the CodeQL job knows the build's database by


@dataclass(slots=True)
class Selection:
    windows_build: bool = False
    binaries: list[Binary] = field(default_factory=list)
    left_out: list[tuple[str, str]] = field(default_factory=list)    # path in the workspace, reason
    gaps: list[str] = field(default_factory=list)


def _products(run_root: Path, receipt: Mapping[str, Any]) -> tuple[list[Product], list[Product]]:
    images, symbols = [], []
    for item in receipt.get("artifacts") or ():
        if item.get("format") in ("pe", "pdb"):
            product = Product(str(item["workspace_path"]), safe_path(run_root, str(item["path"])), str(item["sha256"]),
                              int(item["size_bytes"]))
            (images if item["format"] == "pe" else symbols).append(product)
    return images, symbols


def _distinct(products: Iterable[Product]) -> list[Product]:
    """One of each content."""
    return list({item.sha256: item for item in sorted(products, key=lambda item: item.name, reverse=True)}.values())[::-1]


def _named_pdb(image: Path, identity: tuple[bytes, int]) -> str:
    """The file name of the PDB in the image's own debug record."""
    record = b"RSDS" + identity[0] + struct.pack("<I", identity[1])
    with image.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        found = data.find(record)
        start = found + len(record)
        end = data.find(b"\0", start, start + 4096) if found >= 0 else -1
        return PureWindowsPath(data[start:end].decode("utf-8", "replace")).name.lower() if end >= 0 else ""


def _symbols_of(image: Product, identity: tuple[bytes, int], found: Sequence[Product]) -> Product | None:
    """The PDB of the image. A linker can write a second one without private names, with the same identity."""
    if len(found) == 1:
        return found[0]
    name = _named_pdb(image.path, identity)
    matching = [item for item in found if item.file_name.lower() == name]
    return matching[0] if len(matching) == 1 else None


def _is_ours(prefix: str, symbols: Path) -> bool:
    root = PureWindowsPath(ntpath.normpath(prefix))
    return any(PureWindowsPath(ntpath.normpath(name)).is_relative_to(root) for name in source_names(symbols))


def _of_build(run_root: Path, receipt: Mapping[str, Any], result: Selection) -> list[Binary]:
    unit = str(receipt["build_unit_id"])
    captured = receipt.get("captured_codeql_database")
    prefix = str(captured.get("source_prefix") or "") if isinstance(captured, Mapping) else ""
    images, symbols = _products(run_root, receipt)
    if not prefix:
        if images:
            result.gaps.append(f"the {len(images)} linked binaries of the build {unit} were not read: the build recorded no "
                               "CodeQL database that they belong to")
        return []
    database = str(captured.get("id") or unit)
    pdbs: dict[tuple[bytes, int], list[Product]] = defaultdict(list)
    for item in _distinct(symbols):
        if identity := pairing_identity(item.path, _LIMITS, debug=True):
            pdbs[identity].append(item)
        else:
            result.left_out.append((item.name, UNREADABLE))
    links: dict[tuple[bytes, int], list[Product]] = defaultdict(list)
    for item in sorted(images, key=lambda item: item.name):
        identity = pairing_identity(item.path, _LIMITS, debug=False)
        if identity is None or identity not in pdbs:
            result.left_out.append((item.name, NO_PDB))
        else:
            links[identity].append(item)
    binaries = []
    for identity, same in links.items():
        stems = {item.file_name.lower().rpartition(".")[0] for item in pdbs[identity]}
        image = min(same, key=lambda item: (item.file_name.lower().rpartition(".")[0] not in stems, item.name))
        try:
            chosen = _symbols_of(image, identity, pdbs[identity])
            reason = MANY_PDBS if chosen is None else "" if _is_ours(prefix, chosen.path) else FOREIGN
        except (OSError, ValueError) as exc:
            raise_machine_fault(exc)
            chosen, reason = None, UNREADABLE
        if reason or chosen is None:
            result.left_out.extend((item.name, reason) for item in same)
            continue
        binaries.append(Binary(image, chosen, database))
        result.left_out.extend((item.name, SAME_LINK) for item in same if item is not image)
    return binaries


def select(run_root: Path, receipts: Iterable[Mapping[str, Any]], settings: LinkedBinarySettings) -> Selection:
    """The binaries to read, the largest first."""
    result = Selection()
    found: list[Binary] = []
    for receipt in receipts:
        if is_windows_script_receipt(receipt):
            result.windows_build = True
            if build_succeeded(receipt):
                found.extend(_of_build(run_root, receipt, result))
            else:
                result.gaps.append(f"the Windows build {receipt.get('build_unit_id')} did not succeed, so its linked binaries "
                                   "were not read")
        elif receipt.get("windows_msvc"):
            result.windows_build = True
            result.gaps.append(f"the linked binaries of the build {receipt.get('build_unit_id')} were not read: only those of a "
                               "Windows build script are")
    for item in sorted(found, key=lambda item: (-item.image.size, item.image.name)):
        name = item.image.file_name.lower()
        if settings.binaries and not any(fnmatchcase(name, pattern.lower()) for pattern in settings.binaries):
            result.left_out.append((item.image.name, NOT_CHOSEN))
        elif settings.max_binaries and len(result.binaries) >= settings.max_binaries:
            result.left_out.append((item.image.name, OVER_MAX_BINARIES))
        else:
            result.binaries.append(item)
    return result


def left_out_gaps(left_out: Iterable[tuple[str, str]]) -> list[str]:
    """One text per reason. The job's summary lists every file."""
    reasons: dict[str, list[str]] = defaultdict(list)
    for name, reason in left_out:
        if reason != SAME_LINK:
            reasons[reason].append(name)
    texts = []
    for reason, names in reasons.items():
        more = f" and {len(names) - _NAMED} more" if len(names) > _NAMED else ""
        texts.append(f"{len(names)} linked file{'s' * (len(names) > 1)} not read, because {reason}: {', '.join(names[:_NAMED])}{more}")
    return texts


__all__ = ["Binary", "OUT_OF_TIME", "Product", "Selection", "left_out_gaps", "select"]
