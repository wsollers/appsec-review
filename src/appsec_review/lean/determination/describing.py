"""Bringing a library's shared descriptions into the contracts that name it."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import json
from pathlib import Path
import re

from .component import ComponentContract, ExternalAssumption
from .identity import Dependency
from .libraries import (
    LIMIT_PREFIX,
    LibraryDescriptions,
    LibraryFunction,
    LibraryLimit,
    LibrarySource,
    LibrarySymbol,
    limit_assumption_id,
    outside_id,
    without_type,
)
from .model import ModelManifest
from .vocabulary import AssumptionKind, FormalRole, Guarantor

LIBRARIES_DIR = "data/lean/libraries"

# What the generator writes about a function that is outside the model.
_TYPE = re.compile(r"\S+, compiled as (.+? \((.*?)\)), (?:is not modeled|ends the program)\.")
_FIXED = re.compile(r" It takes (\d+) fixed arguments? and then a variable number of others\.")


def load_libraries(folder: Path) -> tuple[dict[str, LibraryDescriptions], tuple[str, ...]]:
    """The descriptions in a folder by library ID, and what is wrong with each file that cannot be used."""
    found: dict[str, LibraryDescriptions] = {}
    problems = []
    for path in sorted(folder.glob("*.json")):
        try:
            row = LibraryDescriptions.from_mapping(json.loads(path.read_text(encoding="utf-8")))
            if path.stem != row.library_id:
                raise ValueError(f"it describes {row.library_id}, so that has to be its name")
        except (OSError, ValueError) as error:
            problems.append(f"library descriptions {path.name} cannot be used: {error}")
        else:
            found[row.library_id] = row
    return found, tuple(problems)


def compiled_type(statement: str) -> str | None:
    """The type in a generated assumption, in the form that a library file has it."""
    found = _TYPE.match(statement)
    if found is None:
        return None
    fixed = _FIXED.search(statement)
    if fixed is None:
        return found[1]
    # A comma inside braces belongs to a struct, not to the list.
    taken = re.findall(r"(?:\{[^{}]*\}|[^,{}])+", found[2])[:int(fixed[1])]
    return f"{found[1].partition(' (')[0]} ({', '.join([*(row.strip() for row in taken), '...'])})"


def description(library: LibraryDescriptions, entry: LibraryFunction, item: LibrarySymbol) -> ExternalAssumption:
    """The assumption about one function. Which copy of the code it is about is not known yet."""
    return ExternalAssumption(
        outside_id("external", item.symbol), AssumptionKind.LIBRARY_BEHAVIOR, entry.statement, Guarantor.LIBRARY,
        library.terms.title, FormalRole.HYPOTHESIS, entry.lean_expr, library.origin, (entry.documentation,), (),
        library=LibrarySource(library.library_id, entry.entry_id, library.entry_sha256(entry), item.compiled),
        ends_by_exception=entry.ends_by_exception,
        limits=tuple(limit_assumption_id(library.library_id, name) for name in entry.limits))


def limit_assumption(library: LibraryDescriptions, limit: LibraryLimit) -> ExternalAssumption:
    """The assumption about what some descriptions of the library take for granted."""
    kind, guarantor = ((AssumptionKind.PROGRAM_CODE, Guarantor.COMPONENT_OWNER) if limit.searched
                       else (AssumptionKind.ENVIRONMENT, Guarantor.DEPLOYMENT))
    return ExternalAssumption(
        limit_assumption_id(library.library_id, limit.limit_id), kind, limit.statement, guarantor,
        f"for {library.terms.title}", FormalRole.AMBIENT, None, library.origin, (limit.documentation,), (),
        not_used=limit.not_used, not_defined=limit.not_defined)


def expand(contract: ComponentContract, libraries: Mapping[str, LibraryDescriptions]) -> ComponentContract:
    """The contract with every description of the libraries it names, ready for a model to be made.

    Raises ``ValueError`` for a library that is missing or was changed after the contract was written.
    """
    taken = {without_type(row.assumption_id) for row in contract.assumptions}
    if own := sorted(item for item in taken if item.startswith(LIMIT_PREFIX)):
        raise ValueError(f"contract {contract.contract_id} has {own}, but such IDs are for the limits of libraries")
    uses, rows = [], []
    for use in contract.libraries:
        where = f"contract {contract.contract_id} uses library {use.library_id}"
        library = libraries.get(use.library_id)
        if library is None:
            raise ValueError(f"{where}, which has no usable file")
        if library.identity_sha256 != use.sha256:
            raise ValueError(f"{where} as {use.sha256[:12]}, but its file is now {library.identity_sha256[:12]}")
        use.check_sizes(library.terms)
        uses.append(replace(use, terms=library.terms.pinned))
        rows += [limit_assumption(library, limit) for limit in library.limits]
        for entry in library.functions:
            for item in entry.symbols:
                row = description(library, entry, item)
                if row.assumption_id in taken:
                    raise ValueError(f"{where}, which describes {item.symbol}, but so does the contract or another library")
                taken.add(row.assumption_id)
                rows.append(row)
    return replace(contract, libraries=tuple(uses), assumptions=(*contract.assumptions, *rows))


def pin_descriptions(contract: ComponentContract, manifest: ModelManifest) -> ComponentContract:
    """Keep the copied descriptions that a model uses, each pinned to the code that the build calls.

    A limit about the installation is about the same code as the descriptions that name it.

    Raises ``ValueError`` where the build calls a function with another type than the library file gives,
    because the description is about the arguments of that type.
    """
    used: dict[str, list[ExternalAssumption]] = {}
    for row in manifest.generated_assumptions:
        used.setdefault(without_type(row.assumption_id), []).append(row)
    rows: list[ExternalAssumption] = []
    for row in contract.assumptions:
        if row.library is None:
            rows.append(row)
            continue
        for item in used.get(without_type(row.assumption_id), ()):
            if (actual := compiled_type(item.statement)) != row.library.compiled:
                raise ValueError(f"library {row.library.library_id} describes {without_type(row.assumption_id)} as "
                                 f"{row.library.compiled}, but the build calls it as {actual or 'something unknown'}")
            rows.append(replace(row, assumption_id=item.assumption_id, describes=item.describes))
    about: dict[str, dict[tuple[str, str], Dependency]] = {}
    for row in rows:
        for name in row.limits:
            about.setdefault(name, {}).update({item.key: item for item in row.describes})
    kept = []
    for row in rows:
        if row.assumption_id.startswith(LIMIT_PREFIX):
            if row.assumption_id not in about:
                continue
            if not row.searched:
                pins = about[row.assumption_id]
                row = replace(row, describes=tuple(pins[key] for key in sorted(pins)))
        kept.append(row)
    return replace(contract, assumptions=tuple(kept))
