"""The shared descriptions of third-party code: every one can be used, and every contract names the current ones."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.describing import LIBRARIES_DIR, expand, load_libraries
from appsec_review.lean.determination.expressions import parameters_of
from appsec_review.lean.determination.outside import PREFIX, Outside, Signature

ROOT = Path(__file__).resolve().parents[3]
LIBRARIES, PROBLEMS = load_libraries(ROOT / LIBRARIES_DIR)
CONTRACTS = {path.stem: ComponentContract.from_mapping(json.loads(path.read_text(encoding="utf-8")))
             for path in sorted((ROOT / "data/lean/components").glob("*.json"))}
ENTRIES = [pytest.param(library, entry, id=f"{name}-{entry.entry_id}")
           for name, library in LIBRARIES.items() for entry in library.functions]


def test_every_library_file_loads() -> None:
    assert LIBRARIES and PROBLEMS == ()


@pytest.mark.parametrize(("library", "entry"), ENTRIES)
def test_every_description_reads_and_names_each_pointer(library, entry) -> None:
    """A pointer that no condition names would be harmless even if it is null or released."""
    assert "https://" in entry.documentation
    for row in entry.symbols:
        fixed = row.compiled.replace(", ...)", ")")
        listed = Signature.read(f"{row.symbol}, compiled as {fixed}, is not modeled.")
        if library.terms.types or library.terms.questions:
            continue
        covered = Outside.read(f"{PREFIX}{row.symbol}", listed, (), entry.lean_expr).covered
        pointers = {name for name, kind in listed.parameters if kind == "Ptr"}
        assert pointers <= (parameters_of(covered) if covered is not None else set())


@pytest.mark.parametrize("name", CONTRACTS)
def test_every_contract_names_the_current_library_files(name: str) -> None:
    contract = CONTRACTS[name]
    assert len(expand(contract, LIBRARIES).assumptions) >= len(contract.assumptions)
