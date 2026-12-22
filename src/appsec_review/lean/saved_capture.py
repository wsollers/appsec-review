"""Save the compiled form a model was generated from, so that another job can test the same code.

The folder holds ``capture.json`` and one IR file for each unit. Folders the build needs, such as
the source, stay where they are in the run and are named relative to the run folder. The IR is
checked by digest when it is read back. The source folders are not: whoever builds from them
compares the result with the inventory.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any

from appsec_review.storage.atomic import atomic_bytes, atomic_json

from .determination._fields import Fields, is_source_path, unique_by
from .determination.identity import DocumentRef, OutsideSource, Tool, read_ref, read_tool
from .extract.capture import Capture, CapturedUnit

NATIVE_CAPTURE_SCHEMA = "appsec-review/lean-native-capture/1"
INDEX_NAME = "capture.json"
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


def save_capture(
    folder: Path, capture: Capture, inventory: DocumentRef, compiler: Tool, image: OutsideSource, run_root: Path
) -> Path:
    """Write ``capture`` to ``folder`` and return the path of its list. The list is written last."""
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
                      "ir_sha256": unit.ir_sha256 if name else None, "error": unit.error})
    index = folder / INDEX_NAME
    atomic_json(index, {
        "schema": NATIVE_CAPTURE_SCHEMA,
        "inventory": {"id": inventory.id, "sha256": inventory.sha256},
        "compiler": {"name": compiler.name, "version": compiler.version, "sha256": compiler.sha256},
        "image": {"name": image.name, "sha256": image.sha256},
        "source_root": _inside(capture.source_root, run_root),
        "mounts": [{"source": _inside(Path(host), run_root), "target": target}
                   for host, target in sorted(capture.mounts.items())],
        "compilers": dict(sorted(capture.compilers.items())),
        "units": units,
    })
    return index


def _text(value: object, where: str, empty: bool = False) -> str:
    if not isinstance(value, str) or not (value or empty):
        raise ValueError(f"{where} must be text")
    return value


def _unit(raw: object, where: str, folder: Path) -> CapturedUnit:
    read = Fields(raw, where)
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
    source, target = _folder(run_root, read.path("source")), _text(read.take("target"), f"{where}.target")
    read.done()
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
    source = _folder(run_root, read.path("source_root"))
    mounts = read.items("mounts", lambda raw, where: _mount(raw, where, run_root), limit=64)
    compilers = _compilers(read.take("compilers"))
    units = read.items("units", lambda raw, where: _unit(raw, where, folder), limit=_LIMIT)
    read.done()
    unique_by(units, lambda unit: unit.path, "capture.units")
    if inventory is not None and made_from != inventory:
        raise ValueError(f"the saved capture belongs to inventory {made_from.id}, not to {inventory.id}")
    capture = Capture(source, compilers, {unit.path: unit for unit in units},
                      {str(host): target for host, target in mounts})
    return SavedCapture(capture, made_from, compiler, image)
