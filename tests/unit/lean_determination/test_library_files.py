"""The shared descriptions of third-party code: every one can be used, and every contract names the current ones."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.describing import LIBRARIES_DIR, expand, load_libraries
from appsec_review.lean.determination.expressions import parameters_of
from appsec_review.lean.determination.libraries import LibraryUse, TypeSize
from appsec_review.lean.determination.library_calls import LibraryCall, read_outside
from appsec_review.lean.determination.library_module import library_module, stand_in_statement
from appsec_review.lean.determination.outside import PREFIX, Signature
from appsec_review.lean.determination.render import NotRendered
from appsec_review.lean.determination.vocabulary import UndecidedReason
from tests.unit.lean_determination.scenes import NO_UB, Scene

ROOT = Path(__file__).resolve().parents[3]
LIBRARIES, PROBLEMS = load_libraries(ROOT / LIBRARIES_DIR)
CONTRACTS = {path.stem: ComponentContract.from_mapping(json.loads(path.read_text(encoding="utf-8")))
             for path in sorted((ROOT / "data/lean/components").glob("*.json"))}
# Of each type, in the analysed build. A component's contract names them too.
SIZES = {"studio-json-3.7.3": (TypeSize("json", 136, 8), TypeSize("ref", 144, 8), TypeSize("place", 9, 8))}
USES = {name: LibraryUse(name, library.identity_sha256, SIZES[name], library.terms.pinned)
        for name, library in LIBRARIES.items() if library.terms.types or library.terms.questions}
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
        if library.library_id in USES:
            words = library_module(USES[library.library_id]).words
            call = LibraryCall.read(f"{PREFIX}{row.symbol}", Signature.of(row.symbol, fixed), ("f",), entry.lean_expr, words)
            assert call.unclear == () and call.ends is entry.ends_by_exception
            continue
        listed = Signature.read(f"{row.symbol}, compiled as {fixed}, is not modeled.")
        covered = read_outside(f"{PREFIX}{row.symbol}", listed, (), entry.lean_expr).covered
        pointers = {name for name, kind in listed.parameters if kind == "Ptr"}
        assert pointers <= (parameters_of(covered) if covered is not None else set())


@pytest.mark.parametrize("name", USES)
def test_statement_about_the_stand_in_fits_a_record(name: str) -> None:
    """It covers every function of the file at once, so a long file can become too long to prove anything about."""
    source = stand_in_statement(LIBRARIES[name], USES[name]).source
    assert len(source) < 200_000 and all(row.symbol in source for entry in LIBRARIES[name].functions for row in entry.symbols)


@pytest.mark.parametrize("name", CONTRACTS)
def test_every_contract_names_the_current_library_files(name: str) -> None:
    contract = CONTRACTS[name]
    assert len(expand(contract, LIBRARIES).assumptions) >= len(contract.assumptions)


def test_no_contract_describes_a_function_of_the_standard_library_itself() -> None:
    files = [LIBRARIES[name] for name in ("glibc-2.39", "libstdcxx-14.2.0")]
    shared = {f"{PREFIX}{row.symbol}" for library in files for entry in library.functions for row in entry.symbols}
    own = {name: sorted(shared & {row.assumption_id for row in contract.assumptions}) for name, contract in CONTRACTS.items()}
    assert {name: rows for name, rows in own.items() if rows} == {}


def test_same_claim_has_a_statement_only_with_the_library_that_describes_the_call() -> None:
    glibc = LIBRARIES["glibc-2.39"]
    scene = Scene.of(outside={"__errno_location": ("ptr ()", None)})
    with pytest.raises(NotRendered) as refused:
        scene.statement(NO_UB)
    assert (refused.value.reason, refused.value.subject) == (
        UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, f"{PREFIX}__errno_location")
    named = scene.using((glibc, LibraryUse(glibc.library_id, glibc.identity_sha256, (), glibc.terms.pinned)))
    assert "Outside ext'" in named.statement(NO_UB).source
