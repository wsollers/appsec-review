"""The library files that the outside functions of a build come from, for the pins of the assumptions about them."""
from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property

from appsec_review.lean.determination.identity import OutsideSource
from appsec_review.lean.determination.model import LinkedLibrary


@dataclass(frozen=True)
class Installed:
    """``image`` is the one whose libraries the programs of the build link, or None if nobody recorded it.

    ``libraries`` is what ``linked_libraries`` in ``linked`` returned for that image.
    """

    image: OutsideSource | None
    libraries: tuple[LinkedLibrary, ...] = ()

    @cached_property
    def _files(self) -> dict[str, LinkedLibrary]:
        return {symbol: row for row in self.libraries for symbol in row.symbols}

    def digest(self, symbol: str) -> str | None:
        """The digest of the one library file that has ``symbol``. Without such a file it is that of the whole image."""
        if (row := self._files.get(symbol)) is not None:
            return row.sha256
        return None if self.image is None else self.image.sha256

    def detail(self, symbol: str) -> str:
        if (row := self._files.get(symbol)) is not None:
            return f"From {row.file}" + (f" ({row.package.name} {row.package.version})." if row.package else ".")
        if self.image is None:
            return "The build ran in an image of its own that nobody recorded, so its libraries are not known."
        return f"As installed in {self.image.name}."
