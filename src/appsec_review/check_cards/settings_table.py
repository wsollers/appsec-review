"""What different settings would ask, skip and cost, for real places or for counted ones."""
from __future__ import annotations

import random
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from typing import Any

from .answers import estimate
from .library import Library, require
from .selection import Location, Settings, select

_COLUMNS = ("items", "input_tokens", "reread_tokens", "output_tokens", "items_over_the_limit")
_TAKES_INPUT = frozenset({"recognizer:c_input_entry/1", "recognizer:c_remote_request/1"})


def choices(library: Library) -> dict[str, Settings]:
    base, cards = Settings(min_places_per_component=1), [card.id for card in library.cards]
    return {"ask everything": base,
            **{f"minimum {size}": replace(base, min_places_per_component=size) for size in (3, 5, 10, 20)},
            **{f"share {share:.0%}": replace(base, sample_share=dict.fromkeys(cards, share)) for share in (0.5, 0.2, 0.1)}}


def spread(count: int, components: int) -> list[int]:
    """Places per component when a few components hold most of them (an assumption, see the design document)."""
    weights = [1 / (number + 1) ** 1.35 for number in range(components)]
    raw = [count * weight / sum(weights) for weight in weights]
    out = [int(size) for size in raw]
    for number in sorted(range(components), key=lambda index: (out[index] - raw[index], index))[:count - sum(out)]:
        out[number] += 1
    return out


def made_up_places(counts: Mapping[str, int], components: int, reach: Mapping[str, int], seed: int) -> tuple[Location, ...]:
    """Places for counts per fact. ``reach`` weighs the reachability of the places that take no input themselves."""
    chance, out = random.Random(seed), []
    for fact, count in counts.items():
        name = fact.split(":", 1)[-1].split("/")[0]
        owners = [number for number, size in enumerate(spread(count, components)) for _ in range(size)]
        for index, owner in enumerate(owners):
            known = "outside_input" if fact in _TAKES_INPUT else chance.choices(list(reach), list(reach.values()))[0]
            out.append(Location(f"{name}-{index}", f"c{owner:03}", f"{name}/{seed}-{index}.cpp", (10, 19),
                                frozenset({fact}), "cpp", known, source_sha256="x"))
    return tuple(out)


def settings_table(library: Library, runs: Sequence[Iterable[Location]], *, source_tokens: int,
                   only: Iterable[str] = ()) -> list[dict[str, Any]]:
    """One row per choice of settings, averaged over ``runs``. ``only`` counts just the places with one of these facts."""
    require(bool(runs), "the settings table needs places")
    chosen, rows = frozenset(only), []
    places = [tuple(run) for run in runs]
    for name, settings in choices(library).items():
        total: Counter[str] = Counter()
        for run in places:
            selection = select(library, run, settings=settings)
            view = replace(selection, locations=tuple(
                entry for entry in selection.locations if not chosen or entry.facts & chosen))
            shown = {entry.id for entry in view.locations}
            cost = estimate(library, view, source_tokens=source_tokens)
            total.update({column: cost[column] for column in _COLUMNS})
            total["skipped"] += sum(1 for due in selection.due
                                    if due.owner == "inference" and due.left_out and due.subject in shown)
        rows.append({"setting": name, **{key: round(total[key] / len(places)) for key in ("skipped", *_COLUMNS)}})
    return rows


def table_from(library: Library, data: Mapping[str, Any], *, source_tokens: int, only: Iterable[str] = ()) -> str:
    """The table for a file with ``places`` (fields of ``Location``) or with ``counts`` (fact -> number of places)."""
    if "places" in data:
        runs = [[Location(**{**row, "lines": tuple(row["lines"]), "facts": frozenset(row["facts"])})
                 for row in data["places"]]]
    else:
        reach = data.get("reach", {"possibly_reachable": 43, "unknown": 49, "not_reachable": 8})
        runs = [made_up_places(data["counts"], data.get("components", 1), reach, seed)
                for seed in range(data.get("seeds", 5))]
    lines = ["| Setting | Asked | Skipped | Input tokens | Read again | Output tokens | Over the limit |",
             "|---|---|---|---|---|---|---|"]
    for row in settings_table(library, runs, source_tokens=source_tokens, only=only):
        lines.append("| " + " | ".join([row["setting"], *(f"{row[key]:,}" for key in (
            "items", "skipped", "input_tokens", "reread_tokens", "output_tokens", "items_over_the_limit"))]) + " |")
    return "\n".join(lines)
