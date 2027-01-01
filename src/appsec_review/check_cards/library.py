"""Load and strictly validate the pinned check cards."""
from __future__ import annotations

import hashlib
import json
import re
import tomllib
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from appsec_review.application_paths import application_root

RELEASE_SCHEMA = "appsec-review/check-card-release/1"
CARD_SCHEMA = "appsec-review/check-card/1"
DIRECTORY = Path("data/reference/check-cards")
OWNERS = ("inference", "tool")
ANY_LANGUAGE = "any"
# What the caller of a question fetches before it is asked.
FETCHED_FACTS = frozenset({
    "function", "callers", "callees", "sizes", "types", "value_source", "build_settings", "locks", "configuration"})
# The areas in which size never decides whether a card is asked.
ALWAYS_ASK_AREAS = frozenset({
    "authentication", "authorisation", "cryptography", "secrets", "injection", "command execution",
    "deserialisation", "memory safety on received data"})
# The ids of ``job_post_build_security_assessment.hardening``; a test holds the two equal.
TOOL_CHECKS = frozenset({
    "elf.pie", "elf.relro", "elf.now", "elf.nx_stack", "elf.control_flow", "elf.stack_canary", "elf.fortify",
    "pe.dynamic_base", "pe.nx_compat", "pe.high_entropy_va", "pe.guard_cf", "pe.safe_seh", "pe.gs"})
_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
_CWE = re.compile(r"CWE-[1-9][0-9]*\Z")


class CheckCardError(ValueError):
    """A card, a release or an input to the cards breaks its contract."""


def require(condition: object, message: str) -> None:
    if not condition:
        raise CheckCardError(message)


def _spoken(language: str) -> str:
    return "cpp" if language == "c-cpp-header" else language


@dataclass(frozen=True, slots=True)
class Item:
    id: str  # "<card>.<item>", unique in the release
    owner: str
    question: str
    problem: str
    ruled_out: str
    facts: tuple[str, ...] = ()
    attacker: str = ""
    controls: tuple[str, ...] = ()  # a correct answer settles the core of each (with the other items that name it)
    partial: Mapping[str, str] = field(default_factory=dict)  # control -> what this item does not ask
    level3: Mapping[str, str] = field(default_factory=dict)  # asked control -> what level 3 also requires, not asked
    cwes: tuple[str, ...] = ()
    partial_cwes: Mapping[str, str] = field(default_factory=dict)  # weakness -> what this item does not ask of it
    tool_checks: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Card:
    id: str
    version: int
    title: str
    intent: str
    cwes: tuple[str, ...]
    capecs: tuple[str, ...]
    languages: tuple[str, ...]
    applies_to: tuple[str, ...]
    items: tuple[Item, ...]
    notes: Mapping[str, str] = field(default_factory=dict)
    always_ask_area: str = ""
    always_ask_reason: str = ""

    @property
    def all_cwes(self) -> frozenset[str]:
        return frozenset(self.cwes).union(*(item.cwes for item in self.items))

    @property
    def controls(self) -> tuple[str, ...]:
        return tuple(sorted({control for item in self.items for control in item.controls}))

    @property
    def partial_controls(self) -> tuple[str, ...]:
        return tuple(sorted({control for item in self.items for control in item.partial}))

    def speaks(self, language: str) -> bool:
        """An unknown language is asked: leaving it out would hide a place."""
        return (ANY_LANGUAGE in self.languages or _spoken(language) in self.languages
                or language in ("", "unknown"))

    def note(self, language: str) -> str:
        return self.notes.get(_spoken(language), "")


@dataclass(frozen=True, slots=True)
class Reference:
    """The ids a card may name."""
    cwes: frozenset[str]  # those of the crosswalk; each needs a home or a reason
    capecs: Mapping[str, tuple[str, ...]]  # attack pattern -> ATT&CK techniques
    controls: frozenset[str]
    facts: frozenset[str]
    languages: frozenset[str]
    roles: frozenset[str]  # the registered worker roles


@dataclass(frozen=True, slots=True)
class Library:
    release_id: str
    sha256: str
    cards: tuple[Card, ...]
    left_out: Mapping[str, str]
    reference: Reference
    control_facts: Mapping[str, frozenset[str]] = field(default_factory=dict)
    priority: tuple[str, ...] = ()  # controls in the order they are asked when a limit acts

    def card(self, card_id: str) -> Card:
        return next(card for card in self.cards if card.id == card_id)

    @property
    def items(self) -> dict[str, Item]:
        return {item.id: item for card in self.cards for item in card.items}

    @property
    def homes(self) -> dict[str, str]:
        return {cwe: card.id for card in self.cards for cwe in card.cwes}

    @property
    def level3(self) -> dict[str, str]:
        """Control that the items ask at levels 1 and 2 -> what it also requires at level 3 and no item asks."""
        out: dict[str, list[str]] = {}
        for item in self.items.values():
            for control, rest in item.level3.items():
                out.setdefault(control, []).append(rest)
        return {control: " ".join(out[control]) for control in sorted(out)}

    def partial(self, level: int) -> dict[str, dict[str, str]]:
        """Control -> item -> what is not asked of it. No item asks the core of these in a review of this level."""
        out: dict[str, dict[str, str]] = {}
        beyond = self.level3 if level >= 3 else {}
        for item in self.items.values():
            for control in item.controls:
                if control in beyond:
                    out.setdefault(control, {})[item.id] = beyond[control]
            for control, rest in item.partial.items():
                out.setdefault(control, {})[item.id] = rest
        return dict(sorted(out.items()))

    @property
    def partial_cwes(self) -> dict[str, dict[str, str]]:
        """Weakness that is wider than what the items ask -> item -> what the item does not ask of it."""
        out: dict[str, dict[str, str]] = {}
        for item in self.items.values():
            for cwe, rest in item.partial_cwes.items():
                out.setdefault(cwe, {})[item.id] = rest
        return dict(sorted(out.items()))

    def control_applies(self, control: str, facts: Collection[str], language: str) -> bool:
        """Whether a control is in question at a place. Without an entry it is wherever its card applies."""
        wanted = self.control_facts.get(control)
        return wanted is None or bool(wanted & {*facts, f"lang:{_spoken(language)}"})

    def attack_labels(self, card: Card) -> tuple[str, ...]:
        """ATT&CK techniques of the card's patterns: labels for a report, never questions."""
        return tuple(sorted({label for capec in card.capecs for label in self.reference.capecs[capec]}))


@lru_cache(maxsize=1)
def reference() -> Reference:
    from appsec_review.owasp_workbench.c_subjects import FAMILIES
    from appsec_review.owasp_workbench.crosswalk import DIRECTORY as CROSSWALK, load_mode_release
    from appsec_review.owasp_workbench.obligations import PROCEDURES

    root = application_root(CROSSWALK / "release.toml")
    load_mode_release(root)
    mitre = json.loads((root / CROSSWALK / "mitre.json").read_text(encoding="utf-8"))
    asvs = json.loads((root / "data/reference/owasp/catalogs/asvs-5.0.0.json").read_text(encoding="utf-8"))
    spaces = json.loads((root / "data/reference/taxonomy/vocabulary.json").read_text(encoding="utf-8"))["namespaces"]
    graph = json.loads((root / "data/reference/threat-model/interaction-catalog.json").read_text(encoding="utf-8"))
    registry = json.loads((root / "pipeline/guidance/registry.json").read_text(encoding="utf-8"))
    facts = {f"recognizer:{name}" for name in (*FAMILIES, *(rule.recognizer for rule in PROCEDURES))}
    facts |= {f"tag:{term}" for name in ("func", "infra", "data", "surface") for term in spaces[name]["terms"]}
    facts |= {f"interaction:{name}" for name in graph["boundary_for"]}
    facts |= {f"interaction:{row['interaction']}" for row in graph["callees"]}
    facts |= {f"source:{name}" for name in graph["graph_source_classes"]}
    facts |= {f"sink:{name}" for name in graph["graph_sink_classes"]}
    return Reference(
        cwes=frozenset(mitre["weaknesses"]),
        capecs={key: tuple(value["attack"]) for key, value in mitre["patterns"].items()},
        controls=frozenset(row["id"] for row in asvs["records"]), facts=frozenset(facts),
        languages=frozenset(term.removeprefix("lang:") for term in spaces["lang"]["terms"]),
        roles=frozenset(registry["roles"]))


def _keys(row: Mapping[str, Any], required: Collection[str], optional: Collection[str], where: str) -> None:
    require(isinstance(row, Mapping), f"{where}: not a table")
    missing, unknown = set(required) - set(row), set(row) - set(required) - set(optional)
    require(not missing and not unknown, f"{where}: missing {sorted(missing)}, unknown {sorted(unknown)}")


def _text(row: Mapping[str, Any], key: str, where: str) -> str:
    value = row.get(key)
    require(isinstance(value, str) and value.strip(), f"{where}: {key} must be text")
    return " ".join(value.split())


def _list(row: Mapping[str, Any], key: str, known: Collection[str], where: str) -> tuple[str, ...]:
    value = row.get(key, [])
    require(isinstance(value, list) and all(isinstance(entry, str) for entry in value), f"{where}: {key} must be a list")
    require(len(set(value)) == len(value), f"{where}: {key} repeats a value")
    unknown = [entry for entry in value if entry not in known]
    require(not unknown, f"{where}: unknown {key} {unknown}")
    return tuple(value)


def parse_card(row: Mapping[str, Any], known: Reference, extra_cwes: Collection[str] = ()) -> Card:
    where = f"card {row.get('id')}"
    _keys(row, {"schema", "id", "version", "title", "intent", "cwes", "languages", "applies_to", "items"},
          {"capecs", "notes", "always_ask"}, where)
    require(row["schema"] == CARD_SCHEMA, f"{where}: wrong schema")
    require(isinstance(row["id"], str) and _ID.match(row["id"]), f"{where}: invalid id")
    require(type(row["version"]) is int and row["version"] > 0, f"{where}: invalid version")
    cwes = known.cwes | set(extra_cwes)
    languages = _list(row, "languages", known.languages | {ANY_LANGUAGE}, where)
    require(languages, f"{where}: no language")
    notes = row.get("notes", {})
    _keys(notes, (), known.languages, f"{where} notes")
    always = row.get("always_ask")
    if always is not None:
        _keys(always, {"area", "reason"}, (), f"{where} always_ask")
        require(always["area"] in ALWAYS_ASK_AREAS, f"{where}: unknown always_ask area {always['area']}")
    applies_to = _list(row, "applies_to", known.facts, where)
    require(applies_to, f"{where}: applies to nothing")
    require(isinstance(row["items"], list) and row["items"], f"{where}: no items")
    items = tuple(_item(entry, row["id"], known, cwes) for entry in row["items"])
    require(len({item.id for item in items}) == len(items), f"{where}: duplicate item id")
    partly = {cwe for item in items for cwe in item.partial_cwes}
    require(partly <= set(row["cwes"]), f"{where}: a partly asked weakness has no home here {sorted(partly)}")
    both = sorted(partly & {cwe for item in items for cwe in item.cwes})
    require(not both, f"{where}: weaknesses both asked and partly asked {both}")
    return Card(
        id=row["id"], version=row["version"], title=_text(row, "title", where), intent=_text(row, "intent", where),
        cwes=_list(row, "cwes", cwes, where), capecs=_list(row, "capecs", known.capecs, where), languages=languages,
        applies_to=applies_to, items=items, notes={key: _text(notes, key, where) for key in sorted(notes)},
        always_ask_area=always["area"] if always else "",
        always_ask_reason=_text(always, "reason", where) if always else "")


def _item(row: Mapping[str, Any], card_id: str, known: Reference, cwes: Collection[str]) -> Item:
    where = f"item {card_id}.{row.get('id') if isinstance(row, Mapping) else row}"
    _keys(row, {"id", "owner", "question", "problem", "ruled_out"},
          {"facts", "attacker", "controls", "partial", "level3", "cwes", "partial_cwes", "tool_checks"}, where)
    require(isinstance(row["id"], str) and _ID.match(row["id"]), f"{where}: invalid id")
    require(row["owner"] in OWNERS, f"{where}: unknown owner {row['owner']!r}")
    checks = _list(row, "tool_checks", TOOL_CHECKS, where)
    require(bool(checks) == (row["owner"] == "tool"), f"{where}: tool_checks belong to every tool item and to no other")
    facts = _list(row, "facts", FETCHED_FACTS, where)
    require(facts or checks, f"{where}: names no fact to fetch")
    controls, partial = _list(row, "controls", known.controls, where), row.get("partial", {})
    _keys(partial, (), known.controls, f"{where} partial")
    require(not set(partial) & set(controls), f"{where}: a control is both asked and partly asked")
    level3, partial_cwes = row.get("level3", {}), row.get("partial_cwes", {})
    _keys(level3, (), controls, f"{where} level3")
    _keys(partial_cwes, (), cwes, f"{where} partial_cwes")

    def texts(rows: Mapping[str, Any], name: str) -> dict[str, str]:
        return {key: _text(rows, key, f"{where} {name}") for key in sorted(rows)}

    return Item(
        id=f"{card_id}.{row['id']}", owner=row["owner"], question=_text(row, "question", where),
        problem=_text(row, "problem", where), ruled_out=_text(row, "ruled_out", where), facts=facts,
        attacker=_text(row, "attacker", where) if "attacker" in row else "",
        controls=controls, partial=texts(partial, "partial"), level3=texts(level3, "level3"),
        cwes=_list(row, "cwes", cwes, where), partial_cwes=texts(partial_cwes, "partial_cwes"), tool_checks=checks)


def _control_facts(rows: Mapping[str, Any], cards: Collection[Card], known: Reference) -> dict[str, frozenset[str]]:
    """The facts that put a control in question where its card also applies to other places."""
    out = {}
    for control in sorted(rows):
        where = f"release control_facts {control}"
        named = [card for card in cards if control in card.controls or control in card.partial_controls]
        require(named, f"{where}: no item names the control")
        facts = _list(rows, control, known.facts | {f"lang:{name}" for name in known.languages}
                      | {f"cwe:{cwe}" for card in named for cwe in card.all_cwes}, where)
        for card in named:
            reached = {*card.applies_to, *(f"cwe:{cwe}" for cwe in card.all_cwes),
                       *(f"lang:{name}" for name in (known.languages if ANY_LANGUAGE in card.languages else card.languages))}
            require(reached & set(facts), f"{where}: card {card.id} never applies there")
        out[control] = frozenset(facts)
    return out


def load_library(directory: Path | None = None, *, known: Reference | None = None) -> Library:
    """The pinned release. Every crosswalk CWE must have exactly one home or a reason for having none."""
    if directory is None:
        directory = application_root(DIRECTORY / "release.toml") / DIRECTORY
    known = known or reference()
    payload = (directory / "release.toml").read_bytes()
    release = tomllib.loads(payload.decode("utf-8"))
    _keys(release, {"schema", "release_id", "cards", "extra_cwes", "left_out"}, {"control_facts", "priority"}, "release")
    require(release["schema"] == RELEASE_SCHEMA, "release: wrong schema")
    extra = release["extra_cwes"]
    require(all(_CWE.match(cwe) and isinstance(name, str) and name for cwe, name in extra.items()),
            "release: invalid extra CWE")
    require(not set(extra) & known.cwes, "release: an extra CWE is already in the crosswalk")
    cards = []
    for row in release["cards"]:
        _keys(row, {"id", "sha256"}, (), "release card")
        require(isinstance(row["id"], str) and _ID.match(row["id"]), f"release: invalid card id {row['id']!r}")
        data = (directory / "cards" / f"{row['id']}.toml").read_bytes()
        require(hashlib.sha256(data).hexdigest() == row["sha256"], f"card {row['id']}: content is not the pinned one")
        card = parse_card(tomllib.loads(data.decode("utf-8")), known, extra)
        require(card.id == row["id"], f"card {row['id']}: file holds {card.id}")
        cards.append(card)
    require(cards and len({card.id for card in cards}) == len(cards), "release: no card or a duplicate card id")
    unlisted = {path.stem for path in (directory / "cards").glob("*.toml")} - {card.id for card in cards}
    require(not unlisted, f"release: cards not listed {sorted(unlisted)}")
    homes = [cwe for card in cards for cwe in card.cwes]
    twice = sorted({cwe for cwe in homes if homes.count(cwe) > 1})
    require(not twice, f"release: CWEs with two home cards {twice}")
    left_out = {cwe: _text(release["left_out"], cwe, "release left_out") for cwe in sorted(release["left_out"])}
    require(set(left_out) <= known.cwes and not set(left_out) & set(homes),
            "release: left_out names an unknown CWE or one with a home")
    nowhere = sorted(known.cwes - set(homes) - set(left_out))
    require(not nowhere, f"release: CWEs without a card or a reason {nowhere}")
    both = sorted({control for card in cards for control in card.controls}
                  & {control for card in cards for control in card.partial_controls})
    require(not both, f"release: controls both asked and partly asked {both}")
    priority = tuple(_list(release, "priority", known.controls, "release")) if "priority" in release else ()
    unnamed = sorted(set(priority) - {control for card in cards for control in (*card.controls, *card.partial_controls)})
    require(not unnamed, f"release priority: no item names {unnamed}")
    return Library(release["release_id"], hashlib.sha256(payload).hexdigest(), tuple(cards), left_out, known,
                   _control_facts(release.get("control_facts", {}), cards, known), priority)


def pin(directory: Path) -> int:
    """Rewrite the card hashes of a release after an edit. Returns how many changed."""
    path, changed = directory / "release.toml", 0

    def renew(match: re.Match[str]) -> str:
        nonlocal changed
        digest = hashlib.sha256((directory / "cards" / f"{match[2]}.toml").read_bytes()).hexdigest()
        changed += digest != match[4]
        return f"{match[1]}{match[2]}{match[3]}{digest}"

    text = re.sub(r'(id = ")([a-z0-9-]+)(", sha256 = ")([0-9a-f]*)', renew, path.read_text(encoding="utf-8"))
    path.write_text(text, encoding="utf-8", newline="\n")
    return changed
