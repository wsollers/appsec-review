"""Lemmas about ``std::map`` and ``std::set`` for proofs whose statement uses ``CxxMaps``.

They can't be part of ``CxxProof``, because it is compiled without a statement and only a statement brings
``CxxMaps``. A proof that uses them has them as modules of its own, and the checker compiles them like the
rest of it. They import no statement, so it does that once for all proofs about the same model.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from functools import lru_cache
from pathlib import Path

from appsec_review.lean.determination.checker import PROOF_MODULE, ProofModule
from appsec_review.lean.proof_library import offered_statements

#: What a proof imports to use the lemmas. The last part of a piece's name is a number, so none has this name.
MAP_LEMMAS = f"{PROOF_MODULE}.Maps"

_HERE = Path(__file__).resolve().parent
_IMPORT = re.compile(r"^import (\S+)", re.M)
_HOW_TO_READ = """\
The rest is about `std::map` and `std::set`, in the namespace `CxxMaps`, and written in the same way. `m` is a
`Mem`, `size` the size of an entry in bytes, `p` the address of the container, `ns` its nodes in order, each the
number of an allocation. The entry of node `b` is at `.loc (.dyn b) 32`. `Side` is `StdTree.Side`.

The conditions `string(…)` and `disjoint(…)` of a statement are `CxxObjects.string` and `CxxObjects.distinct`. `string_at`
gives what the rules for `std::string` need, and `disjoint_part`, `disjoint_parts` and `members` that two of the listed
things share no memory."""


@lru_cache(maxsize=1)
def map_lemmas() -> tuple[ProofModule, ...]:
    """The modules, each after those it imports. ``MAP_LEMMAS`` is the last one."""
    texts = {".".join(path.relative_to(_HERE).with_suffix("").parts): path.read_text(encoding="utf-8")
             for path in sorted(_HERE.rglob("*.lean"))}
    order: list[str] = []

    def add(name: str) -> None:
        if name in texts and name not in order:
            for used in _IMPORT.findall(texts[name]):
                add(used)
            order.append(name)

    add(MAP_LEMMAS)
    if unused := sorted(texts.keys() - set(order)):
        raise ValueError(f"{MAP_LEMMAS} does not import {', '.join(unused)}")
    return tuple(ProofModule(name, texts[name]) for name in order)


def with_map_lemmas(proof: Sequence[ProofModule]) -> tuple[ProofModule, ...]:
    """The proof with the lemmas in front if it imports them. An earlier proof brings the ones it was made with."""
    bring = MAP_LEMMAS not in {row.name for row in proof} and any(MAP_LEMMAS in _IMPORT.findall(row.text) for row in proof)
    return (*map_lemmas(), *proof) if bring else tuple(proof)


def map_lemmas_digest() -> str:
    return hashlib.sha256("".join(f"{row.name}\0{row.sha256}\n" for row in map_lemmas()).encode()).hexdigest()


@lru_cache(maxsize=1)
def map_lemma_statements() -> str:
    """What the lemmas offer to the writer of a proof, as a continuation of ``proof_library_statements``."""
    return offered_statements({row.name: row.text for row in map_lemmas()}, MAP_LEMMAS, _HOW_TO_READ)


__all__ = ["MAP_LEMMAS", "map_lemma_statements", "map_lemmas", "map_lemmas_digest", "with_map_lemmas"]
