"""Decide, for every place, which items are due and which of them are asked."""
from __future__ import annotations

import hashlib
import json
import posixpath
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
# Facts that say the place itself takes input from outside, whatever the reachability analysis knows.
OUTSIDE_FACTS = frozenset({
    "recognizer:c_remote_request/1", "recognizer:c_input_entry/1", "recognizer:python_http_operation/1",
    "interaction:network_receive", "interaction:network_listen", "interaction:http_request_handle",
    "interaction:rpc_handle", "interaction:local_ipc", "source:remote", "source:ipc", "source:local_user",
    "tag:func:net:http-route", "tag:func:net:graphql", "tag:func:net:grpc", "tag:func:net:websocket",
    "tag:func:net:tls-server", "tag:func:net:raw-socket", "tag:func:exec:ipc", "tag:func:data:file-upload",
    "tag:func:mobile:deeplink", "tag:func:mobile:intent-ipc"})
# The other network tags: they mark an answer, a request that goes out or a rule, and not where input arrives.
NOT_OUTSIDE_FACTS = {
    "tag:func:net:http-response": "writes an answer", "tag:func:net:http-header": "sets a header of an answer",
    "tag:func:net:http-client": "sends a request; its reply is a place of its own when it is read",
    "tag:func:net:tls-client": "opens a connection to a chosen peer", "tag:func:net:redirect": "writes an answer",
    "tag:func:net:cors": "sets a rule for browsers", "tag:func:net:dns": "asks for a name"}
_ENTRY = "tag:surface:entry:"
# In a large group a reason keeps its own place only. A finding elsewhere in the component keeps none there.
_KEEPS_PLACE = frozenset({"finding_at_place", "takes_outside_input", "reachable_from_outside",
                          "possibly_reachable_from_outside"})
OUTSIDE_IN_READER = "club_outside_in_reviewer"


def same_path(path: str) -> str:
    """One spelling per file, as tools disagree about separators, ``./`` and, on Windows, case."""
    return posixpath.normpath(path.replace("\\", "/")).lstrip("/").casefold() if path else ""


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
    source_sha256: str = ""  # of the file's content; an answer about other content does not count
    anchor: str = ""  # what stays when lines move, such as the function's name

    @property
    def place(self) -> tuple[str, int, int]:
        return (same_path(self.path), *self.lines)

    def touches(self, path: str, lines: tuple[int, int]) -> bool:
        return same_path(path) == self.place[0] and lines[0] <= self.lines[1] and self.lines[0] <= lines[1]


@dataclass(frozen=True, slots=True, order=True)
class BuiltFile:
    """A binary of a component. Every tool check for its format needs a result for it."""
    component: str
    name: str  # the ``scope`` of the tool's rows
    format: str  # elf | pe
    sha256: str


@dataclass(frozen=True, slots=True)
class Finding:
    """A finding or lead of any source. An empty component means its owner is unknown: the owners of its file count.

    The path is relative to the source root. Without lines the finding concerns the whole file.
    """
    id: str
    source: str
    cwes: frozenset[str] = frozenset()
    component: str = ""
    path: str = ""
    lines: tuple[int, int] = (0, 0)
    verified: bool = False
    saw_cards: bool = False

    def at(self, location: Location) -> bool:
        if not self.path or same_path(self.path) != location.place[0]:
            return False
        return not self.lines[0] or location.touches(self.path, (self.lines[0], max(self.lines)))


@dataclass(frozen=True, slots=True)
class Settings:
    min_places: int = 1
    min_places_per_component: int = 3
    sample_above: int = 50
    sample_share: Mapping[str, float] = field(default_factory=dict)
    sample_keeps_unknown: bool = False  # keep every place whose reachability is unknown
    sample_always_ask: bool = False  # let sample_share apply to always_ask cards too
    max_locations: int | None = None
    max_items: int = 80
    reviewers_without_cards: tuple[str, ...] = (OUTSIDE_IN_READER,)
    max_cited_share: float = 0.5  # of a piece of shown source that is longer than ``cited_share_above`` lines
    cited_share_above: int = 20
    review_level: int = 2  # the ASVS level of the review

    def __post_init__(self) -> None:
        for name in ("min_places", "min_places_per_component", "sample_above", "max_items", "cited_share_above"):
            require(type(getattr(self, name)) is int and getattr(self, name) >= 1, f"{name} must be a positive integer")
        require(self.max_locations is None or (type(self.max_locations) is int and self.max_locations >= 0),
                "max_locations must be a whole number or absent")
        require(all(isinstance(share, (int, float)) and 0 < share <= 1 for share in self.sample_share.values()),
                "a sample share must be above 0 and at most 1")
        require(isinstance(self.max_cited_share, (int, float)) and 0 < self.max_cited_share < 1,
                "max_cited_share must be above 0 and below 1")
        require(type(self.review_level) is int and self.review_level in (1, 2, 3), "review_level must be 1, 2 or 3")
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
    decision: str  # asked | asked_for_a_reason | sampled | below_minimum_size | language_unsupported
    reasons: tuple[str, ...]
    setting: str
    count_gaps: tuple[str, ...]
    places_left_out: int = 0
    places_left_out_reach_unknown: int = 0
    places_language_unsupported: int = 0  # not part of ``places``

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
    built: tuple[BuiltFile, ...] = ()
    unmatched_findings: tuple[str, ...] = ()  # of an unknown component, in no file with a place

    @cached_property
    def sources(self) -> dict[str, str]:
        """The hash of what each subject was when it was selected."""
        files: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for file in self.built:
            files[f"component:{file.component}"].append((file.name, file.sha256))
        out = {row.subject: hashlib.sha256(json.dumps(files.get(row.subject, [])).encode()).hexdigest()
               for row in self.due if row.owner == "tool"}
        return out | {entry.id: entry.source_sha256 for entry in self.locations}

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


def _reasons(card: Card, location: Location, at_place: bool, weaknesses: Mapping[str, set[str]]) -> set[str]:
    found = {_REACH_REASON[location.reach]} if location.reach in _REACH_REASON else set()
    if location.facts & OUTSIDE_FACTS or any(fact.startswith(_ENTRY) for fact in location.facts):
        found = {"takes_outside_input"}
    if card.always_ask_area:
        found.add("always_ask")
    if at_place or any(fact.startswith("cwe:") for fact in location.facts):
        found.add("finding_at_place")
    if card.all_cwes & weaknesses.get(location.component, set()):
        found.add("finding_of_this_weakness_in_component")
    return found


def _sampled(card: Card, members: Iterable[Location], pool: set[tuple], share: float) -> set[tuple]:
    """The places of ``pool`` whose hash lies below the share, and at least one of them.

    Each place is decided on its own, from its file, anchor (its function) and position among the places with that
    anchor: a new place or moved lines in another function change nothing. The number kept is therefore only close
    to the share.
    """
    seen: dict[tuple[str, str], int] = defaultdict(int)
    scores: dict[tuple, float] = {}
    for member in sorted(members, key=lambda entry: (entry.place, entry.anchor)):
        if member.place in scores:
            continue
        key = member.place[0], member.anchor
        digest = hashlib.sha256("\0".join((card.id, *key, str(seen[key]))).encode()).digest()
        scores[member.place] = int.from_bytes(digest[:8], "big") / 2 ** 64
        seen[key] += 1
    kept = {place for place in pool if scores[place] < share}
    return kept or set(sorted(pool, key=lambda place: (scores[place], place))[:1])


def select(library: Library, locations: Iterable[Location], *, settings: Settings = Settings(),
           findings: Iterable[Finding] = (), count_gaps: Mapping[str, Iterable[str]] | None = None,
           built: Iterable[BuiltFile] = ()) -> Selection:
    """Every due item of every place, asked or with the reason why not. Input order never matters.

    A tool item is due once in every component with a place of its card or a built file. ``count_gaps`` says for a
    component (or ``ALL_COMPONENTS``) why its places may not all have been found.
    """
    places = sorted(locations, key=lambda entry: (entry.rank, entry.id))
    files = tuple(sorted(built))
    gaps = {key: tuple(sorted(set(value))) for key, value in sorted((count_gaps or {}).items())}
    require(len({entry.id for entry in places}) == len(places), "duplicate location id")
    require(len({(file.component, file.name) for file in files}) == len(files), "duplicate built file")
    require(all(file.format in ("elf", "pe") and file.component and file.name and file.sha256 for file in files),
            "a built file needs a component, a name, a hash and the format elf or pe")
    unknown_cards = set(settings.sample_share) - {card.id for card in library.cards}
    require(not unknown_cards, f"sample_share names unknown cards {sorted(unknown_cards)}")
    unknown_roles = set(settings.reviewers_without_cards) - library.reference.roles
    require(not unknown_roles, f"reviewers_without_cards names unknown roles {sorted(unknown_roles)}")
    for entry in places:
        require(entry.id and entry.component and entry.path and entry.source_sha256
                and 0 < entry.lines[0] <= entry.lines[1], f"location {entry.id!r} is incomplete")
        require(entry.reach in REACH, f"location {entry.id}: unknown reach {entry.reach!r}")
        unknown = {fact for fact in entry.facts if not fact.startswith("cwe:")} - library.reference.facts
        require(not unknown, f"location {entry.id}: unknown facts {sorted(unknown)}")
    by_path: dict[str, list[Finding]] = defaultdict(list)
    weaknesses: dict[str, set[str]] = defaultdict(set)
    owners: dict[str, set[str]] = defaultdict(set)
    unmatched: set[str] = set()
    for entry in places:
        owners[entry.place[0]].add(entry.component)
    for finding in findings:
        path = same_path(finding.path)
        by_path[path].append(finding)
        concerned = {finding.component} if finding.component else owners.get(path, set())
        for component in concerned:
            weaknesses[component] |= finding.cwes
        if not concerned:
            unmatched.add(finding.id)

    order = {card.id: index for index, card in enumerate(library.cards)}
    applies: dict[str, list[Card]] = {}
    grouped: dict[tuple[str, str], list[Location]] = defaultdict(list)
    unspoken: dict[tuple[str, str], set[tuple]] = defaultdict(set)
    why_asked: dict[str, dict[str, set[str]]] = {}
    verified: set[str] = set()
    for entry in places:
        found = [(-_matched(card, entry.facts), order[card.id], card) for card in library.cards]
        applies[entry.id] = [card for score, _, card in sorted(found, key=lambda row: row[:2]) if score]
        here = [finding for finding in by_path.get(entry.place[0], ()) if finding.at(entry)]
        if any(finding.verified for finding in here):
            verified.add(entry.id)
        why_asked[entry.id] = {card.id: _reasons(card, entry, bool(here), weaknesses)
                               for card in applies[entry.id] if card.speaks(entry.language)}
        for card in applies[entry.id]:
            if card.speaks(entry.language):
                grouped[card.id, entry.component].append(entry)
            else:
                unspoken[card.id, entry.component].add(entry.place)

    in_target: dict[str, set] = defaultdict(set)
    for (card_id, _), members in grouped.items():
        in_target[card_id].update(member.place for member in members)
    groups, volume = [], {}
    for card in library.cards:
        for component in sorted(name for card_id, name in {*grouped, *unspoken} if card_id == card.id):
            members = grouped.get((card.id, component), [])
            own: dict[tuple, set[str]] = defaultdict(set)
            for member in members:
                own[member.place] |= why_asked[member.id][card.id]
            sites = set(own)
            why = tuple(sorted(set().union(*own.values())))
            missing = (*gaps.get(ALL_COMPONENTS, ()), *gaps.get(component, ()))
            short = [f"{name}={value}" for name, value, size in (
                ("min_places", settings.min_places, len(in_target[card.id])),
                ("min_places_per_component", settings.min_places_per_component, len(sites))) if size < value]
            share = settings.sample_share.get(card.id)
            decision, setting, dropped, unknown_reach = "asked", "", set(), set()
            if not sites:
                decision = "language_unsupported"
            elif short:
                setting = ", ".join(short)
                dropped = {site for site in sites if not own[site]}
                decision = "below_minimum_size" if dropped == sites else "asked_for_a_reason"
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
                    dropped = sites - keep - _sampled(card, members, sites - keep, share)
                    decision = "sampled"
            groups.append(Group(card.id, component, len(sites), len(in_target[card.id]), decision, why, setting,
                                missing, len(dropped), len(dropped & unknown_reach),
                                len(unspoken.get((card.id, component), ()))))
            reason = "not_in_sample" if decision == "sampled" else "below_minimum_size"
            detail = f"{len(sites)} places in the component, {len(in_target[card.id])} in the target; {setting}"
            if missing:
                detail += "; the count is incomplete: " + "; ".join(missing)
            for member in members:
                if member.place in dropped:
                    unseen = member.place in unknown_reach
                    volume[card.id, member.id] = reason, detail + "; reachability unknown" * unseen, unseen

    def urgency(entry: Location) -> tuple[int, int, str]:
        """What a limit takes first: a verified finding, another reason, a card that is always asked, the rest.

        In the rest, a place that input from outside might reach comes before one that it does not.
        """
        found = set().union(*why_asked[entry.id].values())
        step = (0 if entry.id in verified else 1 if found - {"always_ask", "reachability_unknown"}
                else 2 if "always_ask" in found else 3 if found else 4)
        return step, entry.rank, entry.id

    places.sort(key=urgency)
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
    with_file = {file.component for file in files}
    for card in library.cards:
        for component in sorted(with_file | {name for card_id, name in grouped if card_id == card.id}):
            due.extend(Due(f"component:{component}", component, card.id, item.id, item.owner)
                       for item in card.items if item.owner == "tool")
    return Selection(library.sha256, settings, tuple(places),
                     tuple(entry.id for entry in places if not applies[entry.id]), tuple(groups), tuple(due), gaps,
                     files, tuple(sorted(unmatched)))


def _function(evidence: Mapping[str, Any]) -> str:
    """The name of the function a piece of tag evidence lies in, when its producer knows it.

    Symbol ids are not used: they hash the whole source snapshot and change with it.
    """
    result = evidence.get("graph_result") or {}
    block = result.get("caller") or result.get("enclosing_function") or {}
    name = evidence.get("function") or block.get("display")
    return name if isinstance(name, str) else ""


def locations_from_tags(assignments: Iterable[Mapping[str, Any]], library: Library, sources: Mapping[str, str], *,
                        reach: Mapping[tuple[str, int, int], str] | None = None,
                        functions: Mapping[str, Iterable[tuple[str, tuple[int, int]]]] | None = None,
                        ) -> tuple[Location, ...]:
    """The distinct physical places of the tag assignments, by component, each with all its tags.

    A tag on a whole component or project has no place and is not counted. A file shared by several components
    is a place of each. A place whose owner is unknown belongs to the component ``unowned``. ``sources`` maps
    each path to the hash of its content.

    The anchor of a place is the name of its function, from the tag's evidence or else the innermost of
    ``functions`` (path -> name and lines) around it. Without either it is empty, and a place that is added earlier
    in the same file can change which places are sampled.
    """
    facts: dict[tuple[str, tuple[str, int, int]], set[str]] = defaultdict(set)
    named: dict[tuple[str, int, int], set[str]] = defaultdict(set)
    around = {path: sorted(rows, key=lambda row: (row[1][1] - row[1][0], row)) for path, rows in (functions or {}).items()}
    for row in assignments:
        fact = f"tag:{row['tag']}"
        if fact not in library.reference.facts:
            continue
        for evidence in row.get("evidence", ()):
            spot = evidence.get("location") or {}
            if spot.get("path") and spot.get("start_line"):
                place = (spot["path"], int(spot["start_line"]), int(spot.get("end_line") or spot["start_line"]))
                named[place].add(_function(evidence))
                for component in subject_components(row["subject"]) or ("unowned",):
                    facts[component, place].add(fact)
    out = []
    for (component, place), found in sorted(facts.items()):
        require(place[0] in sources, f"no source hash for {place[0]}")
        # Producers name a function with more or less of its scope; the longest name is the most exact one.
        anchor = max(named[place], key=lambda name: (len(name), name)) or next(
            (name for name, lines in around.get(place[0], ()) if lines[0] <= place[1] and place[2] <= lines[1]), "")
        location = Location(f"{component}:{place[0]}:{place[1]}-{place[2]}", component, place[0], place[1:],
                            frozenset(found), language_of(place[0]), source_sha256=sources[place[0]],
                            anchor=anchor)
        out.append(replace(location, reach=(reach or {}).get(place, "unknown")))
    return tuple(out)


_SUFFIXES = {"c": "c", "h": "c-cpp-header", "cc": "cpp", "cpp": "cpp", "cxx": "cpp", "hh": "cpp", "hpp": "cpp",
             "hxx": "cpp", "inl": "cpp", "cs": "csharp", "py": "python", "js": "javascript", "mjs": "javascript",
             "jsx": "javascript", "ts": "typescript", "tsx": "typescript", "java": "java", "kt": "kotlin", "go": "go",
             "rs": "rust", "rb": "ruby", "php": "php", "swift": "swift", "sh": "shell", "ps1": "powershell"}


def language_of(path: str) -> str:
    return _SUFFIXES.get(path.rsplit(".", 1)[-1].lower() if "." in path else "", "unknown")
