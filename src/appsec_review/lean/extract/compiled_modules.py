"""Compiled Lean modules that several builds share, so that each is compiled once."""
from __future__ import annotations

from collections.abc import Iterable
import os
from pathlib import Path

from appsec_review.lean.extract.library import LeanBuild

# ``.stamp`` comes last, because a module without it counts as not compiled.
FILES = (".olean", ".ilean", ".log", ".want", ".stamp")


class CompiledModules:
    """Where each compiled module is, by its stamp: the text, the imports, the options and the Lean version.

    Every build keeps a folder of its own, because two contracts can have different text for one module.
    A rejected module is not kept, so the next build asks Lean again.
    """

    def __init__(self) -> None:
        self.places: dict[str, Path] = {}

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
        base, place = _base(build, name), self.places.get(build.stamp(name))
        # Lean writes to an existing file, and that file could be the one of another build.
        _remove(base)
        if place is None:
            return
        base.parent.mkdir(parents=True, exist_ok=True)
        try:
            for suffix in FILES:
                os.link(place.with_name(place.name + suffix), base.with_name(base.name + suffix))
            lent = build.ready(name)
        except OSError:
            lent = False
        if not lent:
            _remove(base)


def _base(build: LeanBuild, name: str) -> Path:
    return build.folder / "out" / build.path(name)


def _remove(base: Path) -> None:
    for suffix in FILES:
        base.with_name(base.name + suffix).unlink(missing_ok=True)
