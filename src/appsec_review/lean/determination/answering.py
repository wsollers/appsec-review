"""Which contract answers for a function that several contracts of one target list.

Contracts written for different commits can assume different things about the same function. Only the
one for the commit of the run may answer for it. If that is not exactly one contract, none answers.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, ClassVar

from ._fields import Document, Fields, unique_by
from .component import ComponentContract

CONTRACT_CHOICE_SCHEMA = "appsec-review/lean-contract-choice/1"


@dataclass(frozen=True, slots=True)
class WrittenFor:
    """A contract and the commit it was written for, before the job moved it to the run's source."""

    contract_id: str
    git_sha: str | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> WrittenFor:
        read = Fields(raw, where)
        result = cls(read.identifier("contract_id"), read.optional("git_sha", read.git_sha))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class Listing:
    """The functions of one contract that are this function: several if it lists several compiled versions."""

    contract_id: str
    function_ids: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Listing:
        read = Fields(raw, where)
        result = cls(read.identifier("contract_id"), read.scalars("function_ids", "identifier", minimum=1))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class SharedFunction:
    """A function that several contracts list. ``answered_by`` is None if none of them answers for it."""

    source_path: str
    linkage_name: str | None
    qualified_name: str
    listed_by: tuple[Listing, ...]
    answered_by: str | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> SharedFunction:
        read = Fields(raw, where)
        result = cls(read.path("source_path"), read.optional("linkage_name", read.symbol),
                     read.text("qualified_name", 1000), read.items("listed_by", Listing.from_mapping, minimum=2),
                     read.optional("answered_by", read.identifier))
        read.done()
        unique_by(result.listed_by, lambda row: row.contract_id, f"{where}.listed_by")
        return result


@dataclass(frozen=True, slots=True)
class ContractChoice(Document):
    """The contracts of a target, and who answers for the functions that more than one of them lists.

    ``commit`` is the full commit of the run, or None if it is unknown. ``contracts`` includes contracts
    that were read but could not be used. If one of those is chosen, no other contract takes its place.
    """

    SCHEMA: ClassVar[str] = CONTRACT_CHOICE_SCHEMA

    commit: str | None
    contracts: tuple[WrittenFor, ...]
    shared_functions: tuple[SharedFunction, ...]

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ContractChoice:
        read = Fields(raw, "choice")
        read.schema(cls.SCHEMA)
        result = cls(read.optional("commit", read.git_sha),
                     read.items("contracts", WrittenFor.from_mapping, minimum=1),
                     read.items("shared_functions", SharedFunction.from_mapping, limit=100_000))
        read.done()
        known = unique_by(result.contracts, lambda row: row.contract_id, "choice.contracts")
        for row in result.shared_functions:
            listing = [item.contract_id for item in row.listed_by]
            if unknown := sorted(set(listing) - known.keys()):
                raise ValueError(f"choice lists {row.qualified_name} for unknown contracts {unknown}")
            if row.answered_by != _chosen(result.commit, [known[name] for name in listing]):
                raise ValueError(f"choice names the wrong contract for {row.qualified_name}")
        return result

    def answers(self, contract_id: str, function_id: str) -> bool:
        """Whether claims about this function may use this contract. Without a model it still answers.

        A contract that is not in ``contracts`` belongs to another choice, so nothing is known about it.
        """
        row = self.shared(contract_id, function_id)
        return row is None or row.answered_by == contract_id

    def shared(self, contract_id: str, function_id: str) -> SharedFunction | None:
        """The function a contract lists under this ID, if other contracts list it too."""
        if all(row.contract_id != contract_id for row in self.contracts):
            raise ValueError(f"contract {contract_id} is not one of those this choice was made from")
        return next((row for row in self.shared_functions for item in row.listed_by
                     if item.contract_id == contract_id and function_id in item.function_ids), None)

    def no_answer(self, contract_ids: Collection[str]) -> str:
        """Why none of these contracts, which list the same function, answers for it."""
        commits = {row.contract_id: row.git_sha for row in self.contracts}
        reason = "the commit of this run is unknown"
        if self.commit is not None:
            several = any(commits[name] == self.commit for name in contract_ids)
            reason = f"{'more than one' if several else 'none'} of them is for the commit of this run, {self.commit[:12]}"
        named = ", ".join(f"{name} ({(commits[name] or 'no commit')[:12]})" for name in contract_ids)
        return f"{reason}. Contracts: {named}"


def _chosen(commit: str | None, contracts: Sequence[WrittenFor]) -> str | None:
    fitting = [row.contract_id for row in contracts if commit is not None and row.git_sha == commit]
    return fitting[0] if len(fitting) == 1 else None


def choose_contracts(contracts: Sequence[ComponentContract], commit: str | None) -> ContractChoice:
    """Choose before the contracts are moved to the run's source, because that replaces their commits.

    There is no build yet, so two functions are the same if their source file and linkage name are.
    """
    written = {row.contract_id: WrittenFor(row.contract_id, row.snapshot.git_sha) for row in contracts}
    listed: dict[tuple[str, str], dict[str, list[Any]]] = defaultdict(lambda: defaultdict(list))
    for contract in sorted(contracts, key=lambda row: row.contract_id):
        for function in contract.functions:
            key = function.source_path, function.linkage_name or function.qualified_name
            listed[key][contract.contract_id].append(function)
    shared = []
    for _, rows in sorted(listed.items()):
        if len(rows) > 1:
            first = next(iter(rows.values()))[0]
            shared.append(SharedFunction(
                first.source_path, first.linkage_name, first.qualified_name,
                tuple(Listing(name, tuple(item.function_id for item in items)) for name, items in rows.items()),
                _chosen(commit, [written[name] for name in rows])))
    return ContractChoice(commit, tuple(written[name] for name in sorted(written)), tuple(shared))
