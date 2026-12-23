"""Whether results that rest on another contract's proofs agree with what that contract recorded."""
from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .bundle import RoundBundle


def shared_problems(bundles: Iterable[RoundBundle]) -> tuple[str, ...]:
    """Problems with ``DeterminationResult.shared``, given the bundles of every contract of one run.

    One bundle cannot show this, because it holds no records of other contracts. Every record that a
    result names there has to be in the bundle of that contract, from the same round.
    """
    known = {row.contract.contract_id: row for row in bundles}
    records = {name: {
        "proof": {item.ref for item in row.fact_proofs},
        "correspondence record": {item.ref for item in (*row.correspondences, *row.kept_correspondences)},
        "check": {item.ref for item in row.statement_checks}} for name, row in known.items()}
    problems = []
    for name, bundle in sorted(known.items()):
        for result in bundle.results:
            for part in result.shared:
                where, other = f"{name}: result {result.result_id}", known.get(part.contract.id)
                if other is None:
                    problems.append(f"{where} rests on contract {part.contract.id}, which has no bundle in this run")
                    continue
                if (part.contract, part.model) != (other.contract.ref, other.manifest.ref):
                    problems.append(f"{where} rests on another version of contract {part.contract.id} or its model")
                named = (("proof", (item.proof for item in part.facts)),
                         ("correspondence record", (item.record for item in part.correspondence)),
                         ("check", (item.record for item in part.checks)))
                problems.extend(f"{where} names {kind} {ref.id}, which contract {part.contract.id} did not record"
                                for kind, refs in named for ref in refs
                                if ref is not None and ref not in records[part.contract.id][kind])
    return tuple(problems)
