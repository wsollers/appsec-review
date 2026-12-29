"""Decide, for every place, which items are due and which of them are asked."""
from __future__ import annotations

import hashlib
import math
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from functools import cached_property
from typing import Any

from appsec_review.tag_subjects import subject_components

from .library import Card, Library, require

ALL_COMPONENTS = "*"
REACH = ("outside_input", "reachable", "possibly_reachable", "unknown", "not_reachable")
_REACH_REASON = {"outside_input": "takes_outside_input", "reachable": "reachable_from_outside",
                 "possibly_reachable": "possibly_reachable_from_outside", "unknown": "reachability_unknown"}
# In a large group a reason keeps its own place only. A finding elsewhere in the component keeps none there.
_KEEPS_PLACE = frozenset({"finding_at_place", "takes_outside_input", "reachable_from_outside",
                          "possibly_reachable_from_outside"})
OUTSIDE_IN_READER = "club_outside_in_reviewer"


@dataclass(frozen=True, slots=True)
class Location:
    id: str
    component: str
    path: str
    lines: tuple[int, int]
    facts: frozenset[str]
    language: str = "unknown"
    reach: str = "unknown"
    rank: int = 0  # lower is asked first when a limit is reached

    @property
    def place(self) -> tuple[str, int, int]:
        return (self.path, *self.lines)


@dataclass(frozen=True, slots=True)
class Finding:
    """A finding or lead of any source. An empty component means its owner is unknown."""
    id: str
    source: str
    cwes: frozenset[str] = frozenset()
    component: str = ""
    path: str = ""
    lines: tuple[int, int] = (0, 0)
    verified: bool = False
    saw_cards: bool = False

    def at(self, location: Location) -> bool:
        return (self.path == location.path and self.lines[0] <= location.lines[1]
                and location.lines[0] <= self.lines[1])


@dataclass(frozen=True, slots=True)
class Settings:
    min_places: int = 1
    min_places_per_component: int = 3
    sample_above: int = 50
    sample_share: Mapping[str, float] = field(default_factory=dict)
    sample_keeps_unknown: bool = False  # keep every place whose reachability is unknown
    sample_always_ask: bool = False  # let sample_share apply to always_ask cards too
    max_locations: int | None = None
    max_items: int = 60
    reviewers_without_cards: tuple[str, ...] = (OUTSIDE_IN_READER,)

    def __post_init__(self) -> None:
        for name in ("min_places", "min_places_per_component", "sample_above", "max_items"):
            require(type(getattr(self, name)) is int and getattr(self, name) >= 1, f"{name} must be a positive integer")
        require(self.max_locations is None or (type(self.max_locations) is int and self.max_locations >= 0),
                "max_locations must be a whole number or absent")
        require(all(isinstance(share, (int, float)) and 0 < share <= 1 for share in self.sample_share.values()),
                "a sample share must be above 0 and at most 1")
        require(all(type(getattr(self, name)) is bool for name in ("sample_keeps_unknown", "sample_always_ask")),
                "sample_keeps_unknown and sample_always_ask must be true or false")
        require(isinstance(self.reviewers_without_cards, tuple) and OUTSIDE_IN_READER in self.reviewers_without_cards
                and all(isinstance(name, str) and name for name in self.reviewers_without_cards),
                f"reviewers_without_cards must list role ids and include {OUTSIDE_IN_READER}")


@dataclass(frozen=True, slots=True)
class Group:
    """The places of one card in one component, and why they are asked or not."""
    card: str
    component: str
    places: int
    places_in_target: int
    decision: str  # asked | asked_for_a_reason | sampled | below_minimum_size
    reasons: tuple[str, ...]
    setting: str
    count_gaps: tuple[str, ...]
    places_left_out: int = 0
    places_left_out_reach_unknown: int = 0

    @property
    def count_complete(self) -> bool:
        return not self.count_gaps


@dataclass(frozen=True, slots=True)
class Due:
    """One item that needs an outcome. ``left_out`` is empty when it is asked."""
    subject: str  # a location id, or "component:<id>" for a tool item
    component: str
    card: str
    item: str
    owner: str
    left_out: str = ""
    detail: str = ""
    reach_unknown: bool = False  # left out of a sample although outside input might reach the place


@dataclass(frozen=True)
class Selection:
    library_sha256: str
    settings: Settings
    locations: tuple[Location, ...]
    without_card: tuple[str, ...]
    groups: tuple[Group, ...]
    due: tuple[Due, ...]
    count_gaps: Mapping[str, tuple[str, ...]]

    def asked(self, location_id: str) -> tuple[str, ...]:
        return self.questions.get(location_id, ())

    @cached_property
    def questions(self) -> dict[str, tuple[str, ...]]:
        """The items of every location that is asked, in one pass."""
        out: dict[str, list[str]] = defaultdict(list)
        for row in self.due:
            if row.owner == "inference" and not row.left_out:
                out[row.subject].append(row.item)
        return {subject: tuple(items) for subject, items in out.items()}


def _matched(card: Card, facts: frozenset[str]) -> int:
    return len(facts & (set(card.applies_to) | {f"cwe:{cwe}" for cwe in card.all_cwes}))


def _reasons(card: Card, location: Location, findings: Iterable[Finding]) -> set[str]:
    found = {_REACH_REASON[location.reach]} if location.reach in _REACH_REASON else set()
    if card.always_ask_area:
        found.add("always_ask")
    if any(fact.startswith("cwe:") for fact in location.facts):
        found.add("finding_at_place")
    for finding in findings:
        if finding.at(location):
            found.add("finding_at_place")
        if finding.cwes & card.all_cwes and finding.component in ("", location.component):
            found.add("finding_of_this_weakness_in_component")
    return found


def _sampled(card: Card, component: str, places: Iterable[tuple[str, int, int]], share: float) -> set[tuple]:
    """The same share of the same places every time, whatever order they arrive in."""
    ranked = sorted(places, key=lambda place: (
        hashlib.sha256("\0".join((card.id, component, *map(str, place))).encode()).hexdigest(), place))
    return set(ranked[:math.ceil(share * len(ranked))])


def select(library: Library, locations: Iterable[Location], *, settings: Settings = Settings(),
           findings: Iterable[Finding] = (), count_gaps: Mapping[str, Iterable[str]] | None = None,
           components: Iterable[str] = ()) -> Selection:
    """Every due item of every place, asked or with the reason why not. Input order never matters.

    A tool item is due once in every component with a place of its card, and in each of ``components`` (those with a
    built binary). ``count_gaps`` says for a component (or ``ALL_COMPONENTS``) why its places may not all have been found.
    """
    places = sorted(locations, key=lambda entry: (entry.rank, entry.id))
    leads = sorted(findings, key=lambda entry: entry.id)
    gaps = {key: tuple(sorted(set(value))) for key, value in sorted((count_gaps or {}).items())}
    require(len({entry.id for entry in places}) == len(places), "duplicate location id")
    unknown_cards = set(settings.sample_share) - {card.id for card in library.cards}
    require(not unknown_cards, f"sample_share names unknown cards {sorted(unknown_cards)}")
    for entry in places:
        require(entry.id and entry.component and entry.path and 0 < entry.lines[0] <= entry.lines[1],
                f"location {entry.id!r} is incomplete")
        require(entry.reach in REACH, f"location {entry.id}: unknown reach {entry.reach!r}")
        unknown = {fact for fact in entry.facts if not fact.startswith("cwe:")} - library.reference.facts
        require(not unknown, f"location {entry.id}: unknown facts {sorted(unknown)}")

    order = {card.id: index for index, card in enumerate(library.cards)}
    applies: dict[str, list[Card]] = {}
    grouped: dict[tuple[str, str], list[Location]] = defaultdict(list)
    for entry in places:
        found = [(-_matched(card, entry.facts), order[card.id], card) for card in library.cards]
        applies[entry.id] = [card for score, _, card in sorted(found, key=lambda row: row[:2]) if score]
        for card in applies[entry.id]:
            grouped[card.id, entry.component].append(entry)

    in_target: dict[str, set] = defaultdict(set)
    for (card_id, _), members in grouped.items():
        in_target[card_id].update(member.place for member in members)
    groups, volume = [], {}
    for card in library.cards:
        for component in sorted(name for card_id, name in grouped if card_id == card.id):
            members = grouped[card.id, component]
            own: dict[tuple, set[str]] = defaultdict(set)
            for member in members:
                own[member.place] |= _reasons(card, member, leads)
            sites = set(own)
            why = tuple(sorted(set().union(*own.values())))
            missing = (*gaps.get(ALL_COMPONENTS, ()), *gaps.get(component, ()))
            short = [f"{name}={value}" for name, value, size in (
                ("min_places", settings.min_places, len(in_target[card.id])),
                ("min_places_per_component", settings.min_places_per_component, len(sites))) if size < value]
            share = settings.sample_share.get(card.id)
            decision, setting, dropped, unknown_reach = "asked", "", set(), set()
            if short:
                setting = ", ".join(short)
                decision = "asked_for_a_reason" if why else "below_minimum_size"
                dropped = set() if why else set(sites)
            elif share is not None and len(sites) > settings.sample_above:
                setting = f"sample_share={share}, sample_above={settings.sample_above}"
                if card.always_ask_area and not settings.sample_always_ask:
                    decision, setting = "asked_for_a_reason", f"{setting}, sample_always_ask=false"
                else:
                    unknown_reach = {site for site in sites if "reachability_unknown" in own[site]
                                     and not own[site] & _KEEPS_PLACE}
                    keep = {site for site in sites if own[site] & _KEEPS_PLACE}
                    if settings.sample_keeps_unknown:
                        keep |= unknown_reach
                    dropped = sites - keep - _sampled(card, component, sites - keep, share)
                    decision = "sampled"
            groups.append(Group(card.id, component, len(sites), len(in_target[card.id]), decision, why, setting,
                                missing, len(dropped), len(dropped & unknown_reach)))
            reason = "not_in_sample" if decision == "sampled" else "below_minimum_size"
            detail = f"{len(sites)} places in the component, {len(in_target[card.id])} in the target; {setting}"
            if missing:
                detail += "; the count is incomplete: " + "; ".join(missing)
            for member in members:
                if member.place in dropped:
                    unseen = member.place in unknown_reach
                    volume[card.id, member.id] = reason, detail + "; reachability unknown" * unseen, unseen

    due, asked_locations = [], 0
    for entry in places:
        rows, asked = [], 0
        room = settings.max_locations is None or asked_locations < settings.max_locations
        for card in applies[entry.id]:
            for item in card.items:
                if item.owner == "tool":
                    continue
                left_out, detail, unseen = volume.get((card.id, entry.id), ("", "", False))
                if not card.speaks(entry.language):
                    left_out, detail, unseen = "language_unsupported", entry.language, False
                elif not left_out and not room:
                    left_out, detail = "limit", f"max_locations={settings.max_locations}"
                elif not left_out and asked >= settings.max_items:
                    left_out, detail = "limit", f"max_items={settings.max_items}"
                asked += not left_out
                rows.append(Due(entry.id, entry.component, card.id, item.id, item.owner, left_out, detail, unseen))
        asked_locations += bool(asked)
        due.extend(rows)
    built = set(components)
    for card in library.cards:
        for component in sorted(built | {name for card_id, name in grouped if card_id == card.id}):
            due.extend(Due(f"component:{component}", component, card.id, item.id, item.owner)
                       for item in card.items if item.owner == "tool")
    return Selection(library.sha256, settings, tuple(places),
                     tuple(entry.id for entry in places if not applies[entry.id]), tuple(groups), tuple(due), gaps)


def locations_from_tags(assignments: Iterable[Mapping[str, Any]], library: Library, *,
                        reach: Mapping[tuple[str, int, int], str] | None = None) -> tuple[Location, ...]:
    """The distinct physical places of the tag assignments, by component, each with all its tags.

    A tag on a whole component or project has no place and is not counted. A file shared by several components
    is a place of each. A place whose owner is unknown belongs to the component ``unowned``.
    """
    facts: dict[tuple[str, tuple[str, int, int]], set[str]] = defaultdict(set)
    for row in assignments:
        fact = f"tag:{row['tag']}"
        if fact not in library.reference.facts:
            continue
        for evidence in row.get("evidence", ()):
            spot = evidence.get("location") or {}
            if spot.get("path") and spot.get("start_line"):
                place = (spot["path"], int(spot["start_line"]), int(spot.get("end_line") or spot["start_line"]))
                for component in subject_components(row["subject"]) or ("unowned",):
                    facts[component, place].add(fact)
    out = []
    for (component, place), found in sorted(facts.items()):
        location = Location(f"{component}:{place[0]}:{place[1]}-{place[2]}", component, place[0], place[1:],
                            frozenset(found), _language(place[0]))
        out.append(replace(location, reach=(reach or {}).get(place, "unknown")))
    return tuple(out)


_SUFFIXES = {"c": "c", "h": "c-cpp-header", "cc": "cpp", "cpp": "cpp", "cxx": "cpp", "hh": "cpp", "hpp": "cpp",
             "hxx": "cpp", "inl": "cpp", "cs": "csharp", "py": "python", "js": "javascript", "mjs": "javascript",
             "jsx": "javascript", "ts": "typescript", "tsx": "typescript", "java": "java", "kt": "kotlin", "go": "go",
             "rs": "rust", "rb": "ruby", "php": "php", "swift": "swift", "sh": "shell", "ps1": "powershell"}


def _language(path: str) -> str:
    return _SUFFIXES.get(path.rsplit(".", 1)[-1].lower() if "." in path else "", "unknown")
