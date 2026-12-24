"""Count for which functions a finding can get a Lean statement, and where a proof could refute an overflow.

    PYTHONPATH=src python scripts/lean-answerable-findings.py FOLDER [FOLDER ...] [--contract NAME] [--json FILE]

``FOLDER`` holds ``component-contract.json`` and ``model-manifest.json`` files at any depth, as the job
``lean_model_generation`` writes them. A contract and a manifest belong together when they name the same
contract. Nothing is compiled or proved, so a count says what could be tried, not what would succeed.

The columns count the functions that a contract lists: all, those with a model, those for which "no undefined
behavior" can be stated, and those where a proof of that statement could refute a finding. That depends on what the
finding says. ``block`` and ``array`` are for one that clearly goes past the end of a whole heap block, or of a
whole array or object. ``unclear`` is for every other finding about an access outside an array, because it could
be about one element of the array or about the part in use. ``pointer`` is for a finding about something else that
is not only a calculation, such as a null or dangling pointer.
``--contract`` takes a part of a contract's name and can be repeated. ``--json`` writes one row for each function.
"""
from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.container_ends import reads_elements, reads_nodes
from appsec_review.lean.determination.identity import DocumentRef
from appsec_review.lean.determination.member_bounds import unseen
from appsec_review.lean.determination.model import ModelManifest
from appsec_review.lean.determination.proposition import Property
from appsec_review.lean.determination.render import NotRendered, read_versions
from appsec_review.lean.determination.stated_limits import open_elements, pieces, unused_parts

CONTRACT, MANIFEST = "component-contract.json", "model-manifest.json"
NO_UB = Property(V.PropertyTemplate.NO_UNDEFINED_BEHAVIOR)
COLUMNS = ("functions", "model", "statement", "block", "array", "unclear", "pointer")
OWN, CALLED = "limit lost in the function", "limit lost in a called function"
UNCHECKED = "manifest without a list of lost limits"
TIED, INLINE = "pointers tied by the contract", "text inside a short string"
ELEMENT, UNCHECKED_ELEMENTS = "limit of an element lost", "manifest without a list of lost limits of elements"
CONTAINER = "functions of a container that do not check its size"
PIECE = "functions of the program hand out pointers, perhaps into a larger block"
NODES, ELEMENTS = "nodes of a map, set or list are read", "elements of a vector or the like are read without a check"
#: How the texts about memory that is there but not in use begin.
IN_USE = {
    "Nobody checked ": "manifest without a list of memory of which a part can be in use",
    "Only a part ": "array or block of which a part can be in use",
    "The code uses ": CONTAINER,
    "The code gets a pointer ": PIECE,
    "The contract promises ": "contract does not say how much of the memory is in use",
    "The parameter ": "contract does not say how much of the memory is in use",
}


@dataclass(frozen=True)
class Row:
    contract: str
    function: str
    name: str
    has_model: bool
    #: Why there is no statement. None if there is one or if there is no model.
    not_stated: str | None = None
    #: What stands in the way of refuting a finding, for each of the columns.
    block: tuple[str, ...] = ()
    array: tuple[str, ...] = ()
    unclear: tuple[str, ...] = ()
    pointer: tuple[str, ...] = ()
    #: The places in called functions where the limit is lost.
    places: tuple[str, ...] = ()

    def counted(self) -> tuple[bool, ...]:
        stated = self.has_model and self.not_stated is None
        return (True, self.has_model, stated, *(
            stated and not causes for causes in (self.block, self.array, self.unclear, self.pointer)))


def pairs(folders: Iterable[Path]) -> Iterator[tuple[ComponentContract, ModelManifest]]:
    contracts: dict[str, ComponentContract] = {}
    manifests: dict[str, ModelManifest] = {}
    for folder in folders:
        for path in sorted(folder.rglob(CONTRACT)):
            contract = ComponentContract.from_mapping(json.loads(path.read_text(encoding="utf-8")))
            if contracts.setdefault(contract.contract_id, contract) != contract:
                raise ValueError(f"two different versions of contract {contract.contract_id}, one in {path}")
        for path in sorted(folder.rglob(MANIFEST)):
            manifest = ModelManifest.from_mapping(json.loads(path.read_text(encoding="utf-8")))
            if manifests.setdefault(manifest.contract.id, manifest) != manifest:
                raise ValueError(f"two different manifests of contract {manifest.contract.id}, one in {path}")
    if alone := sorted(contracts.keys() ^ manifests.keys()):
        raise ValueError(f"only a contract or only a manifest was found for {', '.join(alone)}")
    for name, contract in sorted(contracts.items()):
        if manifests[name].contract != DocumentRef.of(name, contract):
            raise ValueError(f"the manifest of contract {name} was made for another version of the contract")
        yield contract, manifests[name]


def rows(contract: ComponentContract, manifest: ModelManifest) -> Iterator[Row]:
    for item in contract.functions:
        entry = manifest.function(item.function_id)
        start = Row(contract.contract_id, item.function_id, item.qualified_name, entry is not None and entry.modeled)
        if entry is None or not entry.modeled:
            yield start
            continue
        try:
            questions = read_versions(NO_UB, entry, contract, manifest).questions
        except NotRendered as error:
            yield Row(start.contract, start.function, start.name, True, error.explanation)
            continue
        lost = [limit for question in questions for limit in question.function.unchecked_limits or ()]
        limits = {CALLED if limit.called_from else OWN for limit in lost}

        def lost_limits(only_past_end: bool) -> set[str]:
            texts = {text for question in questions for text in unseen(question, only_past_end=only_past_end)}
            return {cause for text in texts for cause in kinds(text, limits)}

        elements = {UNCHECKED_ELEMENTS if question.function.unchecked_elements is None else ELEMENT
                    for question in questions if open_elements(question.function) is not None}
        in_use = {cause for question in questions for text in unused_parts(question, manifest)
                  for begin, cause in IN_USE.items() if text.startswith(begin)}
        called = [question.function for question in questions]
        absent = {cause for cause, reads in ((NODES, reads_nodes), (ELEMENTS, reads_elements))
                  if any(reads(function, manifest) for function in called)}
        divided = {PIECE for function in called if any(pieces(function, manifest))}
        block = lost_limits(True) | absent
        yield Row(start.contract, start.function, start.name, True, None, *(tuple(sorted(causes)) for causes in (
            block | divided, block | in_use & {CONTAINER, PIECE}, lost_limits(False) | absent | elements | in_use, absent,
            {f"{limit.source_path}:{limit.line}" for limit in lost if limit.called_from})))


def kinds(text: str, limits: set[str]) -> set[str]:
    if text.startswith("The contract says that the text of "):
        return {INLINE}
    if text.startswith("The contract says "):
        return {TIED}
    return limits or {UNCHECKED}


def shape(text: str) -> str:
    """The same reason for another function."""
    text = re.sub(r"^.*? can (?=call )", "The function can ", text)
    return text if len(text) <= 200 else text[:197] + "..."


def table(found: Sequence[Row]) -> Iterator[str]:
    names = list(dict.fromkeys(row.contract for row in found))
    width = max(map(len, (*names, "contract")))
    yield f"{'contract':{width}}  " + "  ".join(f"{name:>9}" for name in COLUMNS)
    for name in (*names, "total"):
        part = [row.counted() for row in found if name in ("total", row.contract)]
        yield f"{name:{width}}  " + "  ".join(f"{sum(column):9}" for column in zip(*part))


def reasons(found: Sequence[Row], most: int) -> Iterator[str]:
    stated = [row for row in found if row.has_model and row.not_stated is None]
    yield "\nWithout a statement, by reason:"
    yield from listed(Counter(shape(row.not_stated) for row in found if row.not_stated is not None), most)
    for title, chosen in (("past the end of a whole heap block", [row.block for row in stated]),
                          ("past the end of a whole array or object", [row.array for row in stated]),
                          ("outside an array in unclear words", [row.unclear for row in stated]),
                          ("about a bad pointer or the like", [row.pointer for row in stated])):
        causes = Counter(cause for part in chosen for cause in part)
        alone = Counter(part[0] for part in chosen if len(part) == 1)
        yield f"\nA finding {title} stays open, by cause (functions / functions with no other cause):"
        yield from (f"  {number:5} / {alone[cause]:<5} {cause}" for cause, number in causes.most_common())
    yield "\nPlaces in called functions where a limit is lost, by number of functions:"
    yield from listed(Counter(place for row in stated for place in row.places), most)


def listed(counts: Counter[str], most: int) -> Iterator[str]:
    ordered = sorted(counts.items(), key=lambda row: (-row[1], row[0]))
    yield from (f"  {number:5} {text}" for text, number in ordered[:most])


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("folders", metavar="FOLDER", type=Path, nargs="+")
    parser.add_argument("--contract", action="append", default=[], help="only contracts with this in their name")
    parser.add_argument("--most", type=int, default=15, help="how many reasons and places to print (default: 15)")
    parser.add_argument("--json", type=Path, help="write one row for each function to this file")
    given = parser.parse_args(arguments)
    try:
        read = [(contract, manifest) for contract, manifest in pairs(given.folders)
                if not given.contract or any(part in contract.contract_id for part in given.contract)]
        found = [row for contract, manifest in read for row in rows(contract, manifest)]
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if not found:
        print("error: no contract with a manifest was found", file=sys.stderr)
        return 2
    print("\n".join((*table(found), *reasons(found, given.most))))
    if given.json is not None:
        given.json.write_text(json.dumps([asdict(row) for row in found], indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
