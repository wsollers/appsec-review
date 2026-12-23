"""Compare the programs a contract names with the built files.

A program is recognised by the file of its ``main``, which the debug information or the build record
has to confirm. The contract's name for it is only shown.
"""
from __future__ import annotations

from collections.abc import Mapping

from appsec_review.lean.determination.component import ComponentContract

from .binaries import Binary
from .placement import IN_BINARY, INLINED, NOT_CHECKED, RULED_OUT, UNCLEAR, Matcher, Placement, Wanted
from .records import Inputs, Row

MAIN = "main"
ABSENT = "absent"


def _state(placement: Placement | None, image: Binary) -> str:
    if placement is None:
        return NOT_CHECKED
    found = next((row for row in placement.found if row.binary.sha256 == image.sha256), None)
    if found is not None:
        return found.status
    return ABSENT if placement.elsewhere.get(image.sha256) in RULED_OUT else UNCLEAR


def _functions_in(image: Binary, functions: Mapping[str, Placement | None]) -> Row:
    states: dict[str, list[str]] = {state: [] for state in (IN_BINARY, INLINED, UNCLEAR, ABSENT, NOT_CHECKED)}
    for name, placement in sorted(functions.items()):
        states[_state(placement, image)].append(name)
    return {"binary": image.name, "sha256": image.sha256, "build_id": image.build_id, "functions": states}


def program_rows(component: str, contract: ComponentContract, placements: Mapping[str, Placement | None],
                 matcher: Matcher, inputs: Inputs) -> list[Row]:
    """The named programs, then every other built file that contains a function of the contract."""
    images = {row.sha256: row for row in matcher.evidence.images}
    rows, named = [], set()
    for program in contract.programs:
        main = matcher.place(Wanted(MAIN, None, MAIN, program.main_path, None, None))
        files = [row.binary for row in main.found if row.status == IN_BINARY
                 and row.source_check in ("debug_information", "build_record")]
        named |= {row.sha256 for row in files}
        listed = {name: placement for name, placement in placements.items()
                  if program.function_ids is None or name in program.function_ids}
        row = {"program": program.program_id, "main": program.main_path, "named_by_contract": True,
               "callers_checked": program.callers_checked, "files": [_functions_in(image, listed) for image in files]}
        rows.append(row)
        if images and not files:
            inputs.gap("program_not_found", f"{component}/{program.program_id}",
                       f"no built file is known to have its main function from {program.main_path}")
        for file in row["files"]:
            if file["functions"][ABSENT]:
                inputs.gap("program_without_listed_function", f"{component}/{program.program_id}",
                           f"the contract says {file['binary']} contains these functions, but it does not: "
                           + ", ".join(file["functions"][ABSENT]))
    for sha256, image in images.items():
        if sha256 in named:
            continue
        file = _functions_in(image, placements)
        if file["functions"][IN_BINARY] or file["functions"][INLINED]:
            rows.append({"program": None, "main": None, "named_by_contract": False, "callers_checked": None,
                         "files": [file]})
            inputs.gap("program_not_in_contract", f"{component}/{image.name}",
                       "the file contains functions of the contract, but the contract does not name it. "
                       "Contracts leave out test programs")
    return rows
