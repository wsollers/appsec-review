"""The shared library files in the Lean container: every description is an assumption that Lean accepts.

Libraries with objects of their own need a stand-in, and ``test_stand_ins_lean.py`` compiles those.
"""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from appsec_review.lean.determination.describing import LIBRARIES_DIR, load_libraries
from appsec_review.lean.determination.libraries import LibraryDescriptions
from appsec_review.lean.determination.proposition import LeanStatement
from tests.integration.lean_determination.test_statements_compile import compiled
from tests.unit.lean_determination.examples import ROOT
from tests.unit.lean_determination.scenes import NO_UB, Scene

# Calls nothing. The assumptions are only written down, and Lean has to accept each of them.
IDLE = {"idle": ("\ndef Model.t.idle.run (ext : Ext) : M (BitVec 32) := pure 0#32\n", "[]")}


def statements(libraries: Mapping[str, LibraryDescriptions]) -> dict[str, LeanStatement]:
    """One for each library, which assumes everything that its file says."""
    return {f"LIBRARY{number}": Scene.of(parameters=(), model="Model.t.idle", outside={
        item.symbol: (item.compiled.replace(", ...)", ")"), entry.lean_expr)
        for entry in library.functions for item in entry.symbols}).statement(NO_UB)
        for number, library in enumerate(libraries.values()) if not library.terms.types and not library.terms.questions}


def test_every_description_compiles(tmp_path: Path) -> None:
    libraries, problems = load_libraries(ROOT / LIBRARIES_DIR)
    assert problems == ()
    assert compiled(tmp_path, IDLE, statements(libraries), "") == {}
