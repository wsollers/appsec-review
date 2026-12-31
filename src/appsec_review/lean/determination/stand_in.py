"""The proof that something meets all descriptions of a library at once, read from its Lean files.

Descriptions that contradict each other would prove anything, so no refutation may rest on a library
without this proof. ``library_module.stand_in_statement`` prints what is proved.
"""
from __future__ import annotations

from pathlib import Path
import re

from .checker import PROOF_MODULE, ProofModule
from .expressions import ExpressionError
from .libraries import STAND_INS, LibraryDescriptions, LibraryUse
from .library_module import library_module, stand_in_statement

_HEAD_LINE = re.compile(r"^(?:import|open) .*$", re.M)
_PLACEHOLDER = re.compile(r"\b(?:STATEMENT|LIBRARY)\b")


def module_name(path: str) -> str:
    """What a stand-in's file is imported as."""
    return ".".join((PROOF_MODULE, *Path(path).relative_to(STAND_INS).with_suffix("").parts))


def stand_in_proof(library: LibraryDescriptions, use: LibraryUse, root: Path) -> tuple[ProofModule, ...]:
    """The modules that prove ``stand_in_statement(library, use)``, from the library's files below ``root``.

    The names of the statement and of the library's module contain digests. The files write ``STATEMENT``
    and ``LIBRARY`` for them in their ``import`` and ``open`` lines.
    Raises ``ExpressionError`` for a library without a stand-in, and ``OSError`` for a missing file.
    """
    stand_in = library.terms.stand_in
    if stand_in is None:
        raise ExpressionError(f"library {library.library_id} has no stand-in")
    names = {"STATEMENT": stand_in_statement(library, use).module, "LIBRARY": library_module(use).name}
    return tuple(ProofModule(module_name(path), _HEAD_LINE.sub(
        lambda line: _PLACEHOLDER.sub(lambda word: names[word[0]], line[0]),
        (root / path).read_text(encoding="utf-8"))) for path in stand_in.files)
