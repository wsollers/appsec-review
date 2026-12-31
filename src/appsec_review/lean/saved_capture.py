"""Save the compiled form a model was generated from, so that another job can test the same code.

The folder holds ``capture.json`` and one IR file for each unit. The folders the build mounts, such
as the source, stay where they are and are named relative to the run folder. A comparison compiles
that source again, so the IR and the mounted folders are both checked by digest when read back.
``Capture.source_root`` is the folder mounted at ``/target``, which may be a parent of the source.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from appsec_review.storage.atomic import atomic_bytes, atomic_json

from .determination._fields import Fields, is_source_path, unique_by
from .determination.identity import DocumentRef, OutsideSource, Tool, read_ref, read_tool
from .extract.capture import Capture, CapturedUnit

NATIVE_CAPTURE_SCHEMA = "appsec-review/lean-native-capture/1"
INDEX_NAME = "capture.json"
TARGET = "/target"
_LIMIT = 100_000


@dataclass(frozen=True, slots=True)
class SavedCapture:
    """A capture, the inventory made from it, and the compiler and image that made it."""

    capture: Capture
    inventory: DocumentRef
    compiler: Tool
    image: OutsideSource


def _inside(path: Path, run_root: Path) -> str:
    """``path`` relative to the run. A folder elsewhere may be gone or different later."""
    try:
        name = Path(path).resolve().relative_to(run_root.resolve()).as_posix()
    except ValueError:
        raise ValueError(f"{path} is not inside the run folder") from None
    if not is_source_path(name):
        raise ValueError(f"{path} does not name a folder inside the run")
    return name


def _folder(run_root: Path, name: str) -> Path:
    root = run_root.resolve()
    found = (root / name).resolve()
    if not found.is_relative_to(root) or not found.is_dir():
        raise ValueError(f"{name} is not a folder of this run")
    return found


def folder_sha256(folder: Path) -> str:
    """A digest of every file name, link target and file content below ``folder``."""
    digest = hashlib.sha256()

    def fail(error: OSError) -> None:
        raise error

    for parent, folders, files in os.walk(folder, onerror=fail):
        folders.sort()
        links = [name for name in folders if Path(parent, name).is_symlink()]
        for name in sorted([*files, *links]):
            path = Path(parent, name)
            if path.is_symlink():
                what, value = "link", os.readlink(path)
            elif path.is_file():
                with path.open("rb") as stream:
                    what, value = "file", hashlib.file_digest(stream, "sha256").hexdigest()
            else:
                what, value = "other", ""
            digest.update(json.dumps([path.relative_to(folder).as_posix(), what, value]).encode() + b"\n")
    return digest.hexdigest()


def save_capture(
    folder: Path, capture: Capture, inventory: DocumentRef, compiler: Tool, image: OutsideSource, run_root: Path
) -> Path:
    """Write ``capture`` to ``folder`` and return the path of its list. The list is written last."""
    others = sorted((Path(host), target) for host, target in capture.mounts.items())
    units = []
    for number, (path, unit) in enumerate(sorted(capture.units.items())):
        name = None
        if unit.ir_path is not None:
            payload = unit.ir_path.read_bytes()
            if hashlib.sha256(payload).hexdigest() != unit.ir_sha256:
                raise ValueError(f"the compiled form of {path} changed after it was captured")
            name = f"{number:05d}.ll"
            atomic_bytes(folder / name, payload)
        units.append({"path": path, "argv": list(unit.argv), "cwd": unit.cwd, "ir": name,
                      "ir_sha256": unit.ir_sha256 if name else None, "error": unit.error,
                      "programs": dict(sorted(capture.programs.get(path, {}).items()))})
    index = folder / INDEX_NAME
    atomic_json(index, {
        "schema": NATIVE_CAPTURE_SCHEMA,
        "inventory": {"id": inventory.id, "sha256": inventory.sha256},
        "compiler": {"name": compiler.name, "version": compiler.version, "sha256": compiler.sha256},
        "image": {"name": image.name, "sha256": image.sha256},
        "folders": [{"path": _inside(host, run_root), "target": target, "sha256": folder_sha256(host)}
                    for host, target in [(capture.source_root, TARGET), *others]],
        "compilers": dict(sorted(capture.compilers.items())),
        "units": units,
    })
    return index


def _text(value: object, where: str, empty: bool = False) -> str:
    if not isinstance(value, str) or not (value or empty):
        raise ValueError(f"{where} must be text")
    return value


def _programs(raw: object, where: str) -> dict[str, bool]:
    if not isinstance(raw, Mapping) or not all(isinstance(value, bool) for value in raw.values()):
        raise ValueError(f"{where} must say for each program whether the unit is certainly part of it")
    return {_text(name, where): value for name, value in raw.items()}


def _unit(raw: object, where: str, folder: Path) -> tuple[CapturedUnit, dict[str, bool]]:
    read = Fields(raw, where)
    programs = _programs(read.take("programs", {}), f"{where}.programs")
    return _compiled(read, where, folder), programs


def _compiled(read: Fields, where: str, folder: Path) -> CapturedUnit:
    path, argv = read.path("path"), read.take("argv")
    if not isinstance(argv, list) or not argv:
        raise read.fail("argv", "must be a command")
    command = tuple(_text(item, f"{where}.argv", empty=True) for item in argv)
    cwd, error = _text(read.take("cwd"), f"{where}.cwd"), _text(read.take("error"), f"{where}.error", empty=True)
    name, sha256 = read.optional("ir", read.path), read.optional("ir_sha256", read.sha256)
    read.done()
    if (name is None) != (sha256 is None):
        raise read.fail("ir", "must be given with ir_sha256")
    if name is None or sha256 is None:
        return CapturedUnit(path, command, cwd, None, None, error or "the unit did not compile")
    file = folder / name
    if "/" in name or file.is_symlink() or not file.is_file():
        raise ValueError(f"the compiled form of {path} is missing")
    if hashlib.sha256(file.read_bytes()).hexdigest() != sha256:
        raise ValueError(f"the compiled form of {path} was changed")
    return CapturedUnit(path, command, cwd, sha256, file, error)


def _mount(raw: object, where: str, run_root: Path) -> tuple[Path, str]:
    read = Fields(raw, where)
    source, target = _folder(run_root, read.path("path")), _text(read.take("target"), f"{where}.target")
    sha256 = read.sha256("sha256")
    read.done()
    if folder_sha256(source) != sha256:
        raise ValueError(f"{source.name}, which holds what the code was built from, was changed")
    if not target.startswith("/"):
        raise read.fail("target", "must be an absolute container path")
    return source, target


def _compilers(raw: object) -> dict[str, str]:
    if not isinstance(raw, Mapping):
        raise ValueError("capture.compilers must be an object")
    return {_text(key, "capture.compilers"): _text(value, "capture.compilers") for key, value in raw.items()}


def load_capture(folder: Path, run_root: Path, inventory: DocumentRef | None = None) -> SavedCapture:
    """Read a saved capture. It is refused if its IR changed or it belongs to another ``inventory``."""
    document: Any = json.loads((folder / INDEX_NAME).read_bytes())
    read = Fields(document, "capture")
    read.schema(NATIVE_CAPTURE_SCHEMA)
    made_from, compiler = read_ref(read, "inventory"), read_tool(read, "compiler")
    image = OutsideSource.from_mapping(read.take("image"), "capture.image")
    mounts = read.items("folders", lambda raw, where: _mount(raw, where, run_root), limit=64)
    compilers = _compilers(read.take("compilers"))
    units = read.items("units", lambda raw, where: _unit(raw, where, folder), limit=_LIMIT)
    read.done()
    unique_by(units, lambda unit: unit[0].path, "capture.units")
    unique_by(mounts, lambda mount: mount[1], "capture.folders")
    source = next((host for host, target in mounts if target == TARGET), None)
    if source is None:
        raise ValueError(f"the saved capture names no folder for {TARGET}")
    if inventory is not None and made_from != inventory:
        raise ValueError(f"the saved capture belongs to inventory {made_from.id}, not to {inventory.id}")
    capture = Capture(source, compilers, {unit.path: unit for unit, _ in units},
                      {str(host): target for host, target in mounts if target != TARGET},
                      {unit.path: programs for unit, programs in units if programs})
    return SavedCapture(capture, made_from, compiler, image)
