"""The places where the check cards apply, from what the accepted indexes already record.

A place is one function of one component, or a few lines where no function is known or the function is longer than one
excerpt. It gets every fact found in it: the recogniser families of the source, security tags, and the source and sink
classes of the program graph with the interactions that the threat-model catalog derives from them. Nothing here looks
for new patterns, and a fact that names no lines makes no place: both are counted.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from appsec_review.check_cards.library import Library
from appsec_review.check_cards.selection import Location, language_of
from appsec_review.review.dispositions import FIRST_PARTY
from appsec_review.threat_model.reference import Reference
from .evidence import EvidenceResolver

# Shown around a fact in code that belongs to no known function.
LINES_BEFORE, LINES_AFTER = 20, 40
_REACHES = ("outside_input", "reachable", "possibly_reachable", "unknown", "not_reachable")
_GRAPH = {"sink_site": ("sink_class", "sink"), "entry_point": ("source_class", "source")}
Reach = Callable[[str, tuple[int, int], str], str]


@dataclass(frozen=True, slots=True)
class Place:
    """Where a location lies: the accepted source record and, if it is one, the whole function."""
    location: Location
    identity: str
    function: str = ""
    whole: bool = False
    custody: Mapping[str, Any] | None = None

    @property
    def locator(self) -> dict[str, Any]:
        return {"kind": "source", "path": self.location.path, "file_sha256": self.location.source_sha256,
                "lines": list(self.location.lines), "source_custody": self.custody}


@dataclass(frozen=True, slots=True)
class CardPlaces:
    places: Mapping[str, Place]
    how_found: Mapping[str, int]
    gaps: Mapping[str, tuple[str, ...]] = field(default_factory=dict)  # by component, or "*" for all of them

    @property
    def locations(self) -> tuple[Location, ...]:
        return tuple(place.location for place in self.places.values())


def priority_rank(library: Library, facts: frozenset[str], language: str) -> int:
    """The position of the first control in the release's order that a card asks about at a place with these facts."""
    asked = {control for card in library.cards if card.speaks(language) and facts & set(card.applies_to)
             for control in (*card.controls, *card.partial_controls)}
    return next((number for number, control in enumerate(library.priority)
                 if control in asked and library.control_applies(control, facts, language)), len(library.priority))


def _recorded(resolver: EvidenceResolver, catalog: Reference, files: Collection[str], known: frozenset[str],
              gaps: dict[str, set[str]], counts: dict[str, int]) -> dict[str, list[tuple[int, int, str, str | None]]]:
    """The facts of the tag and graph indexes by file, as (first line, last line, fact, hash of the file)."""
    found: dict[str, list[tuple[int, int, str, str | None]]] = defaultdict(list)
    shards = tuple(shard for _, shard in sorted(resolver.shards.items()))
    if not any(name == "tags" for name, _ in resolver.shards):
        gaps["*"].add("no security tag index was accepted")
    for row in resolver.scope.store.entities(shards, kinds=("tag_assignment", *_GRAPH), limit=None):
        place = row.get("location") or {}
        path, first, last = place.get("path"), place.get("start_line"), place.get("end_line")
        if row["kind"] == "tag_assignment":
            facts = [f"tag:{(row.get('payload') or {}).get('tag') or row.get('name')}"]
        else:
            key, prefix = _GRAPH[row["kind"]]
            result = (row.get("payload") or {}).get("result") or {}
            name = str(result.get(key) or "")
            interaction = (catalog.interaction_for_sink_class if prefix == "sink"
                           else catalog.interaction_for_source_class)(name)
            facts = [f"{prefix}:{name}", *([f"interaction:{interaction}"] if interaction else [])]
        facts = [fact for fact in facts if fact in known]
        if not facts or path not in files or not resolver._original(row):
            continue
        if not (type(first) is int and type(last) is int and 1 <= first <= last):
            counts["facts_without_lines"] += len(facts)
        else:
            found[path] += [(first, last, fact, place.get("file_sha256")) for fact in facts]
    return found


def _windows(lines: Iterable[int], bounds: tuple[int, int], size: int) -> list[tuple[int, int]]:
    """Excerpts of at most ``size`` lines that together hold every one of ``lines``."""
    out: list[tuple[int, int]] = []
    before = min(LINES_BEFORE, size // 3)
    for line in sorted(set(lines)):
        if out and line <= out[-1][1]:
            continue
        first = max(bounds[0], line - before, out[-1][1] + 1 if out else 1)
        out.append((first, min(bounds[1], first + size - 1)))
    return out


def card_places(resolver: EvidenceResolver, library: Library, catalog: Reference, *,
                components: Iterable[str] | None = None, reach: Reach | None = None) -> CardPlaces:
    """Every place with a fact that the cards know, in first-party source of ``components`` (None: all of them)."""
    wanted = None if components is None else frozenset(components)
    gaps: dict[str, set[str]] = defaultdict(set)
    counts: dict[str, int] = defaultdict(int)
    sources = {source.path: source for source in resolver.scope.source_files
               if getattr(source, "disposition", FIRST_PARTY) == FIRST_PARTY}
    facts = library.reference.facts
    recorded = _recorded(resolver, catalog, sources, facts, gaps, counts)
    places: dict[str, Place] = {}
    for path in sorted(sources):
        owners = [owner for owner in resolver.path_owners(path).owners if wanted is None or owner in wanted]
        if not owners:
            continue
        try:
            text = resolver.source_text(sources[path].identity)
        except (OSError, ValueError) as error:
            for owner in owners:
                gaps[owner].add(f"{path} could not be read: {type(error).__name__}")
            continue
        functions = sorted((item for item in text.subjects if item.kind != "module"),
                           key=lambda item: (item.last - item.first, item.first))
        rows = [(first, last, fact) for first, last, fact, sha in recorded.get(path, ()) if sha in (None, text.sha256)]
        counts["facts_of_other_source"] += len(recorded.get(path, ())) - len(rows)
        rows += [(line, line, fact) for item in functions
                 for family, lines in (*item.families.items(), *item.apart.items())
                 if (fact := f"recognizer:{family}") in facts for line in lines]
        rows += [(line, line, fact) for item in text.subjects if item.kind == "module"
                 for family, lines in item.families.items() if (fact := f"recognizer:{family}") in facts
                 for line in lines]
        found: dict[tuple[int, int, str, bool], set[str]] = defaultdict(set)
        loose: dict[tuple[int, int, str], list[tuple[int, str]]] = defaultdict(list)
        size = resolver.max_source_lines
        for first, last, fact in rows:
            if last > len(text.lines):
                counts["facts_of_other_source"] += 1
                continue
            inside = next((item for item in functions if item.first <= first and last <= item.last), None)
            if inside is None and last - first >= size:
                counts["facts_about_a_whole_file"] += 1
            elif inside is not None and inside.last - inside.first < size:
                found[inside.first, inside.last, inside.name, True].add(fact)
            else:
                key = (inside.first, inside.last, inside.name) if inside else (1, len(text.lines), "")
                loose[key].append((first, fact))
        for (low, high, name), entries in loose.items():
            room = size if name else min(size, LINES_BEFORE + LINES_AFTER)
            for first, last in _windows((line for line, _ in entries), (low, high), room):
                found[first, last, name, False] |= {fact for line, fact in entries if first <= line <= last}
        language = language_of(path)
        for (first, last, name, whole), here in sorted(found.items()):
            counts["functions" if whole else "parts_of_long_functions" if name else "lines_outside_functions"] += 1
            seen = reach(path, (first, last), name) if reach and name else "unknown"
            rank = priority_rank(library, frozenset(here), language) * len(_REACHES) + _REACHES.index(seen)
            for owner in owners:
                place = Location(f"{owner}:{path}:{first}-{last}", owner, path, (first, last), frozenset(here),
                                 language, seen, rank, text.sha256, name)
                places[place.id] = Place(place, sources[path].identity, name, whole, text.custody)
    for name, what in (("facts_without_lines", "name no lines"), ("facts_about_a_whole_file", "concern a whole file"),
                       ("facts_of_other_source", "were recorded for other source")):
        if counts[name]:
            gaps["*"].add(f"{counts[name]} recorded fact(s) {what} and made no place")
    return CardPlaces(places, dict(sorted(counts.items())),
                      {name: tuple(sorted(values)) for name, values in sorted(gaps.items())})
