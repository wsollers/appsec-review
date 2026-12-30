"""Answers that are valid JSON but not what was asked for: one value of the wrong kind, or one that is missing."""
from __future__ import annotations

import copy
from dataclasses import replace
import random
from typing import Any

ODD_VALUES: tuple[Any, ...] = (None, True, 7, -1, 2 ** 62, 0.5, "", " ", "x", "../x\x00", [], {}, [[]], [{}], [None], {"a": [{}]})


def _places(value: Any) -> list[tuple[Any, Any]]:
    items = list(value.items()) if isinstance(value, dict) else list(enumerate(value)) if isinstance(value, list) else []
    return [place for key, child in items for place in ((value, key), *_places(child))]


def with_one_odd_value(answer: Any, chance: random.Random) -> Any:
    """A copy of the answer in which one value anywhere is replaced, left out or repeated."""
    answer = copy.deepcopy(answer)
    if not (places := _places(answer)):
        return chance.choice(ODD_VALUES)
    holder, key = chance.choice(places)
    kind = chance.randrange(10)
    if kind == 0:
        del holder[key]
    elif kind == 1 and isinstance(holder, list):
        holder.append(copy.deepcopy(holder[key]))
    else:
        holder[key] = copy.deepcopy(chance.choice(ODD_VALUES))
    return answer


def malformed_result(result: Any, chance: random.Random) -> Any:
    """The model result with one odd value inside the answer; its envelope (schema, action) stays, so it is read."""
    proposal = dict(result.proposal)
    parts = [key for key in ("result", "requests") if key in proposal] or [None]
    if parts == [None]:
        return replace(result, proposal=with_one_odd_value(proposal, chance))
    return replace(result, proposal={**proposal, parts[0]: with_one_odd_value(proposal[parts[0]], chance)})
