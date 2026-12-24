"""Compiled Lean modules that several builds share, so that each is compiled once.

A run also writes down what it compiled, so that a later run takes over the modules that are still the same.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil

from appsec_review.lean.determination._fields import Fields, plain
from appsec_review.lean.determination.identity import Tool
from appsec_review.lean.extract.library import LeanBuild
from appsec_review.storage.atomic import atomic_json

# ``.stamp`` comes last, because a module without it counts as not compiled.
FILES = (".olean", ".ilean", ".log", ".want", ".stamp")
INDEX_NAME = "compiled-models.json"
SCHEMA = "appsec-review/lean-compiled-models/1"


@dataclass(frozen=True, slots=True)
class EarlierModule:
    """A module that an earlier run compiled: its files without their endings, and the digest of its ``.olean``."""

    base: Path
    sha256: str


class CompiledModules:
    """Where each compiled module is, by its stamp: the text, the imports, the options and the Lean version.

    Every build keeps a folder of its own, because two contracts can have different text for one module.
    A rejected module is not kept, so the next build asks Lean again.
    """

    def __init__(self, earlier: Mapping[str, EarlierModule] | None = None) -> None:
        self.places: dict[str, Path] = {}
        self.earlier = dict(earlier or {})
        #: The stamps of the modules that came from the earlier run.
        self.reused: set[str] = set()

    def compile(self, build: LeanBuild, names: Iterable[str]) -> dict[str, str]:
        """``build.compile``, without the modules that an earlier build has compiled."""
        names = list(names)
        for name in names:
            self._lend(build, name)
        try:
            return build.compile(names)
        finally:
            for name in names:
                if build.ready(name):
                    self.places.setdefault(build.stamp(name), _base(build, name))

    def _lend(self, build: LeanBuild, name: str) -> None:
        if build.ready(name):
            return
        base, stamp = _base(build, name), build.stamp(name)
        # Lean writes to an existing file, and that file could be the one of another build.
        _remove(base)
        if place := self.places.get(stamp):
            _take(build, name, lambda: _link(place, base))
        elif (kept := self.earlier.get(stamp)) and _take(build, name, lambda: _copy(kept, base, stamp)):
            self.reused.add(stamp)

    def save(self, folder: Path, tool: Tool) -> None:
        """Write down for a later run which modules lie under ``folder``, and which Lean compiled them."""
        modules = {stamp: {"path": base.relative_to(folder).as_posix(),
                           "sha256": _file(base, ".stamp").read_text().split()[1]}
                   for stamp, base in sorted(self.places.items())}
        atomic_json(folder / INDEX_NAME, {"schema": SCHEMA, "lean_toolchain": plain(tool), "modules": modules})


def load_compiled(folder: Path, sha256: str, tool: Tool) -> dict[str, EarlierModule]:
    """The modules that a run saved in ``folder``. Raises ValueError or OSError if this Lean cannot use them.

    Only the index is checked here. A module is checked against it when a build takes it.
    """
    raw = (folder / INDEX_NAME).read_bytes()
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise ValueError(f"{INDEX_NAME} is not the file that the settings name: its SHA-256 differs")
    read = Fields(json.loads(raw), INDEX_NAME)
    read.schema(SCHEMA)
    made_by, modules = Tool.from_mapping(read.take("lean_toolchain"), "lean_toolchain"), read.take("modules")
    read.done()
    if made_by != tool:
        raise ValueError(f"another Lean compiled them: {made_by.name} {made_by.version} (image {made_by.sha256[:12]}), "
                         f"and this run has {tool.name} {tool.version} (image {tool.sha256[:12]})")
    if not isinstance(modules, dict):
        raise ValueError(f"{INDEX_NAME}.modules must be an object")
    return {stamp: _earlier(folder, row, f"modules.{stamp}") for stamp, row in modules.items()}


def _earlier(folder: Path, raw: object, where: str) -> EarlierModule:
    read = Fields(raw, where)
    path, sha256 = PurePosixPath(read.text("path", 4096)), read.sha256("sha256")
    read.done()
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"{where}.path must stay in the folder of the index")
    return EarlierModule(folder / path, sha256)


def _base(build: LeanBuild, name: str) -> Path:
    return build.folder / "out" / build.path(name)


def _file(base: Path, suffix: str) -> Path:
    return base.with_name(base.name + suffix)


def _take(build: LeanBuild, name: str, bring: Callable[[], None]) -> bool:
    """Bring the files of a module into the build. Whatever is wrong with them, Lean then compiles it."""
    base = _base(build, name)
    base.parent.mkdir(parents=True, exist_ok=True)
    try:
        bring()
        if build.ready(name):
            return True
    except OSError:
        pass
    _remove(base)
    return False


def _link(place: Path, base: Path) -> None:
    for suffix in FILES:
        os.link(_file(place, suffix), _file(base, suffix))


def _copy(kept: EarlierModule, base: Path, stamp: str) -> None:
    """Copied, because a run may share no file with another one. The digest is the one of the index."""
    for suffix in FILES[:-1]:
        shutil.copyfile(_file(kept.base, suffix), _file(base, suffix))
    _file(base, FILES[-1]).write_text(f"{stamp}\n{kept.sha256}\n")


def _remove(base: Path) -> None:
    for suffix in FILES:
        _file(base, suffix).unlink(missing_ok=True)
