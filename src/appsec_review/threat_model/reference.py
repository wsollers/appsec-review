"""Versioned reference data of the generated threat model (T-107), loaded once and validated closed.

Four files under ``data/reference/threat-model/`` (design section 5): the interaction catalog maps
upstream evidence vocabularies to ``contract.Interaction``, the threat templates are STRIDE questions
and the piece rules classify functional components. The crosswalk separates contextual catalog
routing from each template's explicitly selected, release-verified ASVS requirement/mode pairs. The data
is generic: it names no target. A file that does not match its closed shape raises ``ValueError``
naming the file and the field; nothing is repaired or defaulted.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from types import MappingProxyType
from typing import Any, Mapping

from appsec_review.graph.contract import SinkClass, SourceClass
from appsec_review.indexing.matrix import canonical_language
from appsec_review.observability.findings.contracts import AttackerPosition
from appsec_review.owasp_workbench import crosswalk as asvs
from appsec_review.threat_model.contract import (
    CROSSWALK_SCHEMA, FUNCTIONAL_PIECES_SCHEMA, INTERACTION_CATALOG_SCHEMA, THREAT_TEMPLATES_SCHEMA,
    AuthProof, BoundaryKind, ElementKind, ExpectedControl, Interaction, PieceKind, Stride, _SLUG,
)

REFERENCE_DIRECTORY = Path("data/reference/threat-model")
INTERACTION_CATALOG_FILE = "interaction-catalog.json"
THREAT_TEMPLATES_FILE = "threat-templates.json"
CROSSWALK_FILE = "threat-crosswalk.json"
FUNCTIONAL_PIECES_FILE = "functional-pieces.json"
# The keys of ``contract.Origin.reference_data``, each with the file it hashes.
SHA256_KEYS: Mapping[str, str] = MappingProxyType({
    "interaction_catalog_sha256": INTERACTION_CATALOG_FILE,
    "threat_templates_sha256": THREAT_TEMPLATES_FILE,
    "crosswalk_sha256": CROSSWALK_FILE,
    "functional_pieces_sha256": FUNCTIONAL_PIECES_FILE,
})

DEPENDENCY_CATEGORIES = frozenset({
    "auth", "compression", "crypto", "database", "http_client", "scripting", "serialization", "tls",
})
MITIGATION_EVIDENCE_KINDS = frozenset({"graph_guard", "graph_sanitizer", "owasp_control_result",
                                       "configuration_observation", "declared_security_state"})
DIRECTIONS = frozenset({"inbound", "outbound"})
CALLEE_LANGUAGES = frozenset({"c", "cpp", "csharp", "go", "java", "javascript", "php", "python", "ruby", "rust",
                              "swift", "tsx", "typescript"})
# Crosswalk catalog keys with the form of the chapter, group or entry ids each one holds.
CROSSWALK_CATALOGS: Mapping[str, re.Pattern[str]] = MappingProxyType({
    "asvs": re.compile(r"V[1-9][0-9]*"),
    "masvs": re.compile(r"MASVS-[A-Z]+"),
    "top10_2025": re.compile(r"A[0-9]{2}:2025"),
    "api_top10_2023": re.compile(r"API[1-9][0-9]*:2023"),
})

_CWE = re.compile(r"CWE-[1-9][0-9]*")
_TEMPLATE_ID = re.compile(r"[a-z][a-z0-9]*(-[a-z0-9]+)*")
_KEY = re.compile(r"[a-z][a-z0-9_]*")
_CALLEE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_DEPENDENCY_MATCH = re.compile(r"[a-z0-9][a-z0-9+._-]*\*?")


def language_matches(language: str, allowed: tuple[str, ...]) -> bool:
    """Whether an index language is one of the catalog's, on the canonical form of both.

    The catalog says ``cpp`` where the index stores ``C++`` or ``C/C++``. The canonical form keeps
    one name per language family, so a name listed for ``c`` also matches a C++ call.
    """
    return canonical_language(language) in {canonical_language(item) for item in allowed}


@dataclass(frozen=True, slots=True)
class BoundaryRule:
    """The trust boundary a flow of one interaction crosses and the derived entity beyond it."""
    boundary_kind: BoundaryKind
    external_key: str
    external_name: str
    direction: str


@dataclass(frozen=True, slots=True)
class Template:
    """One STRIDE question for a flow of ``interaction`` crossing ``boundary_kind`` in ``direction``."""
    template_id: str
    stride: Stride
    interaction: Interaction
    boundary_kind: BoundaryKind
    direction: str
    title: str
    question: str
    obligations: tuple[str, ...]
    mitigation_evidence: tuple[str, ...]

    @property
    def applies_to(self) -> Mapping[str, str]:
        return MappingProxyType({"interaction": self.interaction.value, "boundary_kind": self.boundary_kind.value,
                                 "direction": self.direction})


@dataclass(frozen=True, slots=True)
class ElementTemplate:
    """One STRIDE question for a DFD element of ``element_kind`` or an untemplated internal flow."""
    template_id: str
    stride: Stride
    element_kind: ElementKind
    interaction: Interaction | None
    title: str
    question: str
    obligations: tuple[str, ...]
    mitigation_evidence: tuple[str, ...]

    @property
    def applies_to(self) -> Mapping[str, str | None]:
        return MappingProxyType({
            "element_kind": self.element_kind.value,
            "interaction": None if self.interaction is None else self.interaction.value,
        })


@dataclass(frozen=True, slots=True)
class PieceRule:
    """Deterministic classification rule mapping evidence signals to a functional system piece."""
    kind: PieceKind
    slug: str
    name: str
    summary: str
    priority: int
    interactions: tuple[Interaction, ...]
    boundary_kinds: tuple[BoundaryKind, ...]
    dependency_categories: tuple[str, ...]
    tag_keywords: tuple[str, ...]
    path_keywords: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ControlSelection:
    supplier_role: str
    controls: tuple[ExpectedControl, ...]
    unmapped_reason: str | None


@dataclass(frozen=True, slots=True)
class Reference:
    sha256s: Mapping[str, str]
    versions: Mapping[str, int]
    source_classes: Mapping[str, Interaction | None]
    sink_classes: Mapping[str, Interaction | None]
    signals: Mapping[tuple[str, str | None], Interaction]
    callees: Mapping[str, Interaction]
    callee_languages: Mapping[str, tuple[str, ...]]
    callee_proofs: Mapping[str, AuthProof]
    dependency_names: Mapping[str, str]
    dependency_prefixes: tuple[tuple[str, str], ...]
    boundaries: Mapping[Interaction, BoundaryRule | None]
    templates: tuple[Template, ...]
    untemplated: tuple[Interaction, ...]
    crosswalk: Mapping[str, Mapping[str, tuple[str, ...]]]
    unmapped: Mapping[str, tuple[str, ...]]
    control_selections: Mapping[str, ControlSelection]
    element_templates: tuple[ElementTemplate, ...] = ()
    piece_rules: tuple[PieceRule, ...] = ()

    def interaction_for_source_class(self, source_class: str) -> Interaction | None:
        return self.source_classes.get(str(source_class))

    def interaction_for_sink_class(self, sink_class: str) -> Interaction | None:
        return self.sink_classes.get(str(sink_class))

    def interaction_for_signal(self, category: str, surface: str | None = None) -> Interaction | None:
        """The exact ``(category, surface)`` row, else the category's row that names no surface."""
        exact = self.signals.get((category, surface))
        return exact if exact is not None else self.signals.get((category, None))

    def callee_names(self) -> tuple[str, ...]:
        return tuple(sorted(self.callees))

    def interaction_for_callee(self, name: str) -> Interaction | None:
        return self.callees.get(name)

    def languages_for_callee(self, name: str) -> tuple[str, ...]:
        return self.callee_languages.get(name, ())

    def proof_for_callee(self, name: str) -> AuthProof:
        """What an ``auth_verify`` call shows about the other side."""
        return self.callee_proofs.get(name, AuthProof.IDENTITY)

    def dependency_category(self, name: str) -> str | None:
        """Exact lowercase name first, then the longest prefix rule; also tried on the last name segment."""
        normalized = name.strip().lower()
        candidates = [normalized]
        segment = re.split(r"[/:]", normalized)[-1]
        if segment and segment != normalized:
            candidates.append(segment)
        for candidate in candidates:
            if candidate in self.dependency_names:
                return self.dependency_names[candidate]
            for prefix, category in self.dependency_prefixes:
                if candidate.startswith(prefix):
                    return category
        return None

    def boundary_for(self, interaction: Interaction) -> BoundaryRule | None:
        return self.boundaries[Interaction(interaction)]

    def templates_for(self, interaction: Interaction, boundary_kind: BoundaryKind, direction: str) -> tuple[Template, ...]:
        return tuple(item for item in self.templates
                     if item.interaction == interaction and item.boundary_kind == boundary_kind
                     and item.direction == direction)

    def controls_for_flow(self, interaction: Interaction, direction: str) -> tuple[ExpectedControl, ...]:
        """What the threats of such a flow may expect, whichever trust boundary it crosses."""
        return tuple(dict.fromkeys(control for item in self.templates
                                   if item.interaction == interaction and item.direction == direction
                                   for control in self.expected_controls_for(item.template_id)))

    def element_templates_for(self, element_kind: ElementKind,
                              interaction: Interaction | None = None) -> tuple[ElementTemplate, ...]:
        return tuple(
            item for item in self.element_templates
            if item.element_kind == element_kind and item.interaction == interaction
        )

    def piece_rule_for(self, kind: PieceKind) -> PieceRule:
        for rule in self.piece_rules:
            if rule.kind == kind:
                return rule
        raise KeyError(kind)

    def crosswalk_for(self, template_id: str) -> Mapping[str, tuple[str, ...]]:
        return self.crosswalk[template_id]

    def expected_controls_for(self, template_id: str) -> tuple[ExpectedControl, ...]:
        return self.control_selections[template_id].controls

    def supplier_role_for(self, template_id: str) -> str:
        return self.control_selections[template_id].supplier_role


def _fail(file: str, field: str, problem: str) -> None:
    raise ValueError(f"{file}: {field}: {problem}")


def _object(file: str, field: str, value: Any, required: set[str], optional: frozenset[str] = frozenset()) -> dict:
    if not isinstance(value, dict):
        _fail(file, field, "must be an object")
    missing, unknown = required - set(value), set(value) - required - optional
    if missing:
        _fail(file, field, f"missing keys {sorted(missing)}")
    if unknown:
        _fail(file, field, f"unknown keys {sorted(unknown)}")
    return value


def _array(file: str, field: str, value: Any) -> list:
    if not isinstance(value, list):
        _fail(file, field, "must be an array")
    return value


def _text(file: str, field: str, value: Any, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or "\x00" in value:
        _fail(file, field, "must be nonempty trimmed text")
    if pattern is not None and not pattern.fullmatch(value):
        _fail(file, field, f"{value!r} does not have the required form")
    return value


def _member(file: str, field: str, value: Any, enum: Any) -> Any:
    if not isinstance(value, str):
        _fail(file, field, "must be text")
    try:
        return enum(value)
    except ValueError:
        _fail(file, field, f"unknown value {value!r}")


def _choice(file: str, field: str, value: Any, allowed: frozenset[str]) -> str:
    if not isinstance(value, str) or value not in allowed:
        _fail(file, field, f"unknown value {value!r}")
    return value


def _texts(file: str, field: str, value: Any, *, pattern: re.Pattern[str] | None = None,
           allowed: frozenset[str] | None = None, nonempty: bool = False) -> tuple[str, ...]:
    items = _array(file, field, value)
    for index, item in enumerate(items):
        if allowed is not None:
            _choice(file, f"{field}[{index}]", item, allowed)
        else:
            _text(file, f"{field}[{index}]", item, pattern)
    if len(items) != len(set(items)):
        _fail(file, field, "repeats a value")
    if nonempty and not items:
        _fail(file, field, "must not be empty")
    return tuple(items)


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _read(directory: Path, file: str, schema: str) -> tuple[dict, str]:
    try:
        data = (directory / file).read_bytes()
    except OSError as error:
        raise ValueError(f"{file}: file: cannot be read ({type(error).__name__})") from error
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except ValueError as error:
        raise ValueError(f"{file}: file: is not valid JSON ({error})") from error
    if not isinstance(document, dict):
        _fail(file, "file", "must be an object")
    if document.get("schema") != schema:
        _fail(file, "schema", f"must be {schema!r}")
    version = document.get("version")
    if type(version) is not int or version < 1:
        _fail(file, "version", "must be a positive integer")
    return document, hashlib.sha256(data).hexdigest()


def _class_map(file: str, field: str, value: Any, enum: Any) -> Mapping[str, Interaction | None]:
    expected = {item.value for item in enum}
    mapping = _object(file, field, value, expected)
    return MappingProxyType({key: None if mapping[key] is None else _member(file, f"{field}.{key}", mapping[key], Interaction)
                             for key in sorted(mapping)})


def _interaction_catalog(file: str, document: dict) -> dict[str, Any]:
    _object(file, "file", document, {"schema", "version", "graph_source_classes", "graph_sink_classes",
                                     "prioritization_signals", "callees", "dependency_categories", "boundary_for"})
    signals: dict[tuple[str, str | None], Interaction] = {}
    for index, row in enumerate(_array(file, "prioritization_signals", document["prioritization_signals"])):
        field = f"prioritization_signals[{index}]"
        _object(file, field, row, {"category", "interaction"}, frozenset({"surface"}))
        key = (_text(file, f"{field}.category", row["category"], _KEY),
               _text(file, f"{field}.surface", row["surface"], _KEY) if "surface" in row else None)
        if key in signals:
            _fail(file, field, f"repeats the signal {key[0]}/{key[1]}")
        signals[key] = _member(file, f"{field}.interaction", row["interaction"], Interaction)
    callees: dict[str, Interaction] = {}
    languages: dict[str, tuple[str, ...]] = {}
    proofs: dict[str, AuthProof] = {}
    for index, row in enumerate(_array(file, "callees", document["callees"])):
        field = f"callees[{index}]"
        _object(file, field, row, {"name", "interaction", "languages"}, frozenset({"proves"}))
        name = _text(file, f"{field}.name", row["name"], _CALLEE)
        if name in callees:
            _fail(file, f"{field}.name", f"repeats the callee {name!r}")
        callees[name] = _member(file, f"{field}.interaction", row["interaction"], Interaction)
        languages[name] = tuple(sorted(_texts(file, f"{field}.languages", row["languages"], allowed=CALLEE_LANGUAGES,
                                              nonempty=True)))
        if "proves" in row:
            proofs[name] = _member(file, f"{field}.proves", row["proves"], AuthProof)
            if callees[name] is not Interaction.AUTH_VERIFY:
                _fail(file, f"{field}.proves", f"only an auth_verify callee proves something, not {name!r}")
    names: dict[str, str] = {}
    prefixes: dict[str, str] = {}
    for index, row in enumerate(_array(file, "dependency_categories", document["dependency_categories"])):
        field = f"dependency_categories[{index}]"
        _object(file, field, row, {"match", "category"})
        match = _text(file, f"{field}.match", row["match"], _DEPENDENCY_MATCH)
        category = _choice(file, f"{field}.category", row["category"], DEPENDENCY_CATEGORIES)
        table, key = (prefixes, match[:-1]) if match.endswith("*") else (names, match)
        if key in table:
            _fail(file, f"{field}.match", f"repeats the rule {match!r}")
        table[key] = category
    rules = _object(file, "boundary_for", document["boundary_for"], {item.value for item in Interaction})
    boundaries: dict[Interaction, BoundaryRule | None] = {}
    entity_names: dict[str, str] = {}
    for interaction in Interaction:
        field, row = f"boundary_for.{interaction.value}", rules[interaction.value]
        if row is None:
            boundaries[interaction] = None
            continue
        _object(file, field, row, {"boundary_kind", "external_entity", "direction"})
        entity = _object(file, f"{field}.external_entity", row["external_entity"], {"key", "name"})
        key = _text(file, f"{field}.external_entity.key", entity["key"], _KEY)
        name = _text(file, f"{field}.external_entity.name", entity["name"])
        if entity_names.setdefault(key, name) != name:
            _fail(file, f"{field}.external_entity.name", f"the entity {key!r} has two names")
        boundaries[interaction] = BoundaryRule(_member(file, f"{field}.boundary_kind", row["boundary_kind"], BoundaryKind),
                                               key, name, _choice(file, f"{field}.direction", row["direction"], DIRECTIONS))
    return {
        "source_classes": _class_map(file, "graph_source_classes", document["graph_source_classes"], SourceClass),
        "sink_classes": _class_map(file, "graph_sink_classes", document["graph_sink_classes"], SinkClass),
        "signals": MappingProxyType(dict(sorted(signals.items(), key=lambda item: (item[0][0], item[0][1] or "")))),
        "callees": MappingProxyType(dict(sorted(callees.items()))),
        "callee_languages": MappingProxyType(dict(sorted(languages.items()))),
        "callee_proofs": MappingProxyType(dict(sorted(proofs.items()))),
        "dependency_names": MappingProxyType(dict(sorted(names.items()))),
        "dependency_prefixes": tuple(sorted(prefixes.items(), key=lambda item: (-len(item[0]), item[0]))),
        "boundaries": MappingProxyType(boundaries),
    }


def _templates(file: str, document: dict, boundaries: Mapping[Interaction, BoundaryRule | None]
               ) -> tuple[tuple[Template, ...], tuple[ElementTemplate, ...], tuple[Interaction, ...]]:
    _object(file, "file", document, {"schema", "version", "templates", "element_templates", "untemplated"})
    templates: dict[str, Template] = {}
    for index, row in enumerate(_array(file, "templates", document["templates"])):
        field = f"templates[{index}]"
        _object(file, field, row, {"template_id", "stride", "applies_to", "title", "question", "obligations",
                                   "mitigation_evidence"})
        template_id = _text(file, f"{field}.template_id", row["template_id"], _TEMPLATE_ID)
        if template_id in templates:
            _fail(file, f"{field}.template_id", f"repeats the template {template_id!r}")
        applies = _object(file, f"{field}.applies_to", row["applies_to"], {"interaction", "boundary_kind", "direction"})
        interaction = _member(file, f"{field}.applies_to.interaction", applies["interaction"], Interaction)
        kind = _member(file, f"{field}.applies_to.boundary_kind", applies["boundary_kind"], BoundaryKind)
        direction = _choice(file, f"{field}.applies_to.direction", applies["direction"], DIRECTIONS)
        rule = boundaries[interaction]
        if rule is None or (rule.boundary_kind, rule.direction) != (kind, direction):
            _fail(file, f"{field}.applies_to",
                  f"the interaction catalog has no {direction} {kind.value} boundary for {interaction.value}")
        templates[template_id] = Template(
            template_id, _member(file, f"{field}.stride", row["stride"], Stride), interaction, kind, direction,
            _text(file, f"{field}.title", row["title"]), _text(file, f"{field}.question", row["question"]),
            _texts(file, f"{field}.obligations", row["obligations"], nonempty=True),
            _texts(file, f"{field}.mitigation_evidence", row["mitigation_evidence"], allowed=MITIGATION_EVIDENCE_KINDS,
                   nonempty=True))
    untemplated = tuple(_member(file, f"untemplated[{index}]", item, Interaction)
                        for index, item in enumerate(_array(file, "untemplated", document["untemplated"])))
    if len(untemplated) != len(set(untemplated)):
        _fail(file, "untemplated", "repeats a value")
    templated = {item.interaction for item in templates.values()}
    for interaction in Interaction:
        if interaction in templated and interaction in untemplated:
            _fail(file, "untemplated", f"{interaction.value} has templates")
        if interaction not in templated and interaction not in untemplated:
            _fail(file, "untemplated", f"{interaction.value} has no template and is not listed")
    untemplated_set = set(untemplated)
    element_templates: dict[str, ElementTemplate] = {}
    for index, row in enumerate(_array(file, "element_templates", document["element_templates"])):
        field = f"element_templates[{index}]"
        _object(file, field, row, {"template_id", "stride", "applies_to", "title", "question", "obligations",
                                   "mitigation_evidence"})
        template_id = _text(file, f"{field}.template_id", row["template_id"], _TEMPLATE_ID)
        if template_id in templates or template_id in element_templates:
            _fail(file, f"{field}.template_id", f"repeats the template {template_id!r}")
        applies = _object(file, f"{field}.applies_to", row["applies_to"], {"element_kind", "interaction"})
        element_kind = _member(file, f"{field}.applies_to.element_kind", applies["element_kind"], ElementKind)
        raw_interaction = applies["interaction"]
        interaction_opt = (
            None
            if raw_interaction is None
            else _member(file, f"{field}.applies_to.interaction", raw_interaction, Interaction)
        )
        if interaction_opt is not None and interaction_opt not in untemplated_set:
            _fail(file, f"{field}.applies_to.interaction",
                  f"{interaction_opt.value} must be an untemplated internal interaction")
        element_templates[template_id] = ElementTemplate(
            template_id, _member(file, f"{field}.stride", row["stride"], Stride), element_kind, interaction_opt,
            _text(file, f"{field}.title", row["title"]), _text(file, f"{field}.question", row["question"]),
            _texts(file, f"{field}.obligations", row["obligations"], nonempty=True),
            _texts(file, f"{field}.mitigation_evidence", row["mitigation_evidence"], allowed=MITIGATION_EVIDENCE_KINDS,
                   nonempty=True))
    return (
        tuple(templates[key] for key in sorted(templates)),
        tuple(element_templates[key] for key in sorted(element_templates)),
        tuple(sorted(untemplated)),
    )


def _functional_pieces(file: str, document: dict) -> tuple[PieceRule, ...]:
    _object(file, "file", document, {"schema", "version", "pieces"})
    rules: dict[PieceKind, PieceRule] = {}
    slugs: set[str] = set()
    priorities: set[int] = set()
    allowed_interactions = frozenset(item.value for item in Interaction)
    allowed_boundaries = frozenset(item.value for item in BoundaryKind)
    for index, row in enumerate(_array(file, "pieces", document["pieces"])):
        field = f"pieces[{index}]"
        _object(file, field, row, {"kind", "slug", "name", "summary", "priority", "interactions", "boundary_kinds",
                                   "dependency_categories", "tag_keywords", "path_keywords"})
        kind = _member(file, f"{field}.kind", row["kind"], PieceKind)
        if kind in rules:
            _fail(file, f"{field}.kind", f"repeats piece kind {kind.value!r}")
        slug = _text(file, f"{field}.slug", row["slug"], _SLUG)
        if slug in slugs:
            _fail(file, f"{field}.slug", f"repeats slug {slug!r}")
        slugs.add(slug)
        priority = row["priority"]
        if type(priority) is not int or not 1 <= priority <= 100:
            _fail(file, f"{field}.priority", "must be an integer from 1 to 100")
        if priority in priorities:
            _fail(file, f"{field}.priority", f"repeats priority {priority}")
        priorities.add(priority)
        interactions = tuple(Interaction(item) for item in _texts(file, f"{field}.interactions", row["interactions"],
                                                                  allowed=allowed_interactions))
        boundary_kinds = tuple(BoundaryKind(item) for item in _texts(file, f"{field}.boundary_kinds",
                                                                     row["boundary_kinds"],
                                                                     allowed=allowed_boundaries))
        dep_categories = _texts(file, f"{field}.dependency_categories", row["dependency_categories"],
                                allowed=DEPENDENCY_CATEGORIES)
        tag_keywords = _texts(file, f"{field}.tag_keywords", row["tag_keywords"], pattern=_KEY)
        path_keywords = _texts(file, f"{field}.path_keywords", row["path_keywords"], pattern=_KEY)
        rules[kind] = PieceRule(
            kind=kind, slug=slug, name=_text(file, f"{field}.name", row["name"]),
            summary=_text(file, f"{field}.summary", row["summary"]), priority=priority,
            interactions=interactions, boundary_kinds=boundary_kinds,
            dependency_categories=dep_categories, tag_keywords=tag_keywords, path_keywords=path_keywords,
        )
    missing = {item.value for item in PieceKind} - {item.value for item in rules}
    if missing:
        _fail(file, "pieces", f"missing piece kinds {sorted(missing)}")
    return tuple(sorted(rules.values(), key=lambda item: (item.priority, item.kind.value)))


def _control_selection(file: str, field: str, value: Any, release: asvs.ModeRelease) -> ControlSelection:
    row = _object(file, field, value, {"supplier_role", "requirements"}, frozenset({"unmapped_reason"}))
    role = _text(file, f"{field}.supplier_role", row["supplier_role"])
    requirements = row["requirements"]
    if not isinstance(requirements, dict):
        _fail(file, f"{field}.requirements", "must be an object")
    if not requirements:
        if "unmapped_reason" not in row:
            _fail(file, field, "empty requirements must name an unmapped_reason")
        return ControlSelection(role, (), _text(file, f"{field}.unmapped_reason", row["unmapped_reason"]))
    if "unmapped_reason" in row:
        _fail(file, field, "mapped requirements cannot name an unmapped_reason")
    controls = []
    for requirement in sorted(requirements):
        path = f"{field}.requirements.{requirement}"
        for mode in sorted(_texts(file, path, requirements[requirement], nonempty=True)):
            if mode not in release.modes or requirement not in release.modes[mode].controls:
                _fail(file, path, f"{requirement}/{mode} is not an exact requirement/failure-mode pair in the release")
            controls.append(ExpectedControl(release.manifest["release"], release.sha256, requirement, mode))
    return ControlSelection(role, tuple(controls), None)


def _crosswalk(file: str, document: dict, template_ids: frozenset[str], release_root: Path
               ) -> tuple[Mapping[str, Mapping[str, tuple[str, ...]]], Mapping[str, tuple[str, ...]],
                          Mapping[str, ControlSelection]]:
    _object(file, "file", document, {"schema", "version", "control_release", "templates", "unmapped"})
    pin = _object(file, "control_release", document["control_release"], {"release", "sha256"})
    if pin["release"] != asvs.RELEASE:
        _fail(file, "control_release.release", f"must be {asvs.RELEASE!r}")
    digest = _text(file, "control_release.sha256", pin["sha256"], re.compile("[0-9a-f]{64}"))
    try:
        release = asvs.load_mode_release(release_root, expected_sha256=digest)
    except (ValueError, OSError) as error:
        raise ValueError(f"{file}: control_release: {error}") from error
    rows = document["templates"]
    if not isinstance(rows, dict):
        _fail(file, "templates", "must be an object")
    unknown, missing = set(rows) - template_ids, template_ids - set(rows)
    if unknown:
        _fail(file, "templates", f"unknown template ids {sorted(unknown)}")
    if missing:
        _fail(file, "templates", f"templates without a crosswalk row {sorted(missing)}")
    positions = frozenset(item.value for item in AttackerPosition)
    crosswalk: dict[str, Mapping[str, tuple[str, ...]]] = {}
    selections: dict[str, ControlSelection] = {}
    mapped: dict[str, set[str]] = {catalog: set() for catalog in CROSSWALK_CATALOGS}
    for template_id in sorted(rows):
        field = f"templates.{template_id}"
        row = _object(file, field, rows[template_id], {*CROSSWALK_CATALOGS, "cwe_families", "attacker_positions",
                                                      "control_selection"})
        selections[template_id] = _control_selection(file, f"{field}.control_selection", row["control_selection"], release)
        entry = {catalog: _texts(file, f"{field}.{catalog}", row[catalog], pattern=pattern)
                 for catalog, pattern in CROSSWALK_CATALOGS.items()}
        for catalog, ids in entry.items():
            mapped[catalog].update(ids)
        entry["cwe_families"] = _texts(file, f"{field}.cwe_families", row["cwe_families"], pattern=_CWE)
        entry["attacker_positions"] = _texts(file, f"{field}.attacker_positions", row["attacker_positions"],
                                             allowed=positions, nonempty=True)
        crosswalk[template_id] = MappingProxyType(entry)
    lists = _object(file, "unmapped", document["unmapped"], set(CROSSWALK_CATALOGS))
    unmapped: dict[str, tuple[str, ...]] = {}
    for catalog, pattern in CROSSWALK_CATALOGS.items():
        unmapped[catalog] = _texts(file, f"unmapped.{catalog}", lists[catalog], pattern=pattern)
        both = mapped[catalog] & set(unmapped[catalog])
        if both:
            _fail(file, f"unmapped.{catalog}", f"{sorted(both)} are mapped by a template")
    return MappingProxyType(crosswalk), MappingProxyType(unmapped), MappingProxyType(selections)


def load_reference_from(directory: Path, *, release_root: Path = asvs.ROOT) -> Reference:
    """Validate four standalone reference files against the installed release or an explicit checkout."""
    directory = Path(directory)
    catalog_document, catalog_sha256 = _read(directory, INTERACTION_CATALOG_FILE, INTERACTION_CATALOG_SCHEMA)
    templates_document, templates_sha256 = _read(directory, THREAT_TEMPLATES_FILE, THREAT_TEMPLATES_SCHEMA)
    crosswalk_document, crosswalk_sha256 = _read(directory, CROSSWALK_FILE, CROSSWALK_SCHEMA)
    pieces_document, pieces_sha256 = _read(directory, FUNCTIONAL_PIECES_FILE, FUNCTIONAL_PIECES_SCHEMA)
    catalog = _interaction_catalog(INTERACTION_CATALOG_FILE, catalog_document)
    templates, element_templates, untemplated = _templates(THREAT_TEMPLATES_FILE, templates_document,
                                                           catalog["boundaries"])
    all_ids = frozenset(item.template_id for item in (*templates, *element_templates))
    crosswalk, unmapped, selections = _crosswalk(CROSSWALK_FILE, crosswalk_document, all_ids, release_root)
    piece_rules = _functional_pieces(FUNCTIONAL_PIECES_FILE, pieces_document)
    return Reference(
        sha256s=MappingProxyType({"interaction_catalog_sha256": catalog_sha256,
                                  "threat_templates_sha256": templates_sha256,
                                  "crosswalk_sha256": crosswalk_sha256,
                                  "functional_pieces_sha256": pieces_sha256}),
        versions=MappingProxyType({INTERACTION_CATALOG_FILE: catalog_document["version"],
                                   THREAT_TEMPLATES_FILE: templates_document["version"],
                                   CROSSWALK_FILE: crosswalk_document["version"],
                                   FUNCTIONAL_PIECES_FILE: pieces_document["version"]}),
        templates=templates, element_templates=element_templates, untemplated=untemplated,
        crosswalk=crosswalk, unmapped=unmapped, control_selections=selections, piece_rules=piece_rules, **catalog)


def load_reference(repository_root: Path) -> Reference:
    """Load the reference data of the checkout at ``repository_root``."""
    root = Path(repository_root)
    return load_reference_from(root / REFERENCE_DIRECTORY, release_root=root)
