"""The collation pass (T-5008): closed facet tags for first-party files and components.

Design: ``docs/architecture/collation-pass.md``. The pass runs as the ``collation.collate_facets``
unit of ``job_security_tagging`` after capability collection. It reads only the attempt's accepted
shards and hash-verified first-party source bytes, applies the pinned collation rules of the
capability-rules file, and publishes ``tag-assignment/1`` records in the facet namespaces
(``role``, ``exposure``, ``trust``, ``mechanism``, ``asset``, ``state``) plus one ``target:*`` class
per component. Every record names its basis, its evidence span or the assignments it derives from,
and the rule that produced it. Tags are routing data: a wrong facet can only misroute.

A missing source is a named gap, never a guessed tag. Facets are assigned only to files the T-165
dispositions keep first-party; vendored, SDK, generated and test files are counted, not tagged.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from itertools import islice
from pathlib import PurePosixPath
import re
from typing import Any

from appsec_review.config.collation import CollationSettings
from appsec_review.config.declared_entry_points import MAX_FAMILY, DeclaredEntryPoint, name_regex
from appsec_review.graph.crosscheck import SourceFile
from appsec_review.retrieval import EntityKind
from appsec_review.retrieval.source_text import UTF_8, WINDOWS_1252, SourceEncodingError, decode_source_text
from appsec_review.review.dispositions import FIRST_PARTY
from appsec_review.storage import canonical_json

from .code_text import code_lines
from .producers import AcceptedIndexes, Row, Scope, _evidence
from .taxonomy import (
    COLLATION_NAMESPACES, FACET_NAMESPACES, TARGET_NAMESPACE, CapabilityRules, Vocabulary, assignment,
    merge_assignments, split_tag, subject_components,
)


COLLATION_SCHEMA = "appsec-review/collation-pass/1"
PRODUCER = "collation"
RULE_PREFIX = "collation:"
_MAX_COMPONENT_EVIDENCE = 16
_CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}
# Library kinds from catalog build points and language-build artifact projections.
LIBRARY_KINDS = frozenset({"static_library", "shared_library", "object_library", "interface_library",
                           "module_library", "jar", "war", "ear"})
# Target documents that establish a component-level mechanism (indexing.target_documents.KINDS).
DOCUMENT_MECHANISMS = {"openapi": "mechanism:http", "postman": "mechanism:http", "graphql": "mechanism:http",
                       "protobuf": "mechanism:rpc", "asyncapi": "mechanism:rpc"}
MECHANISM_PREFIX = "mechanism:"
# The structural target classes the collector derives in code; the data-driven ones are target_rules.
STRUCTURAL_TARGET_RULES = {
    "target-library": "target:library", "target-build-tooling": "target:build-tooling",
    "target-test-only": "target:test-only",
}
# What the operator states by listing a function: outside data reaches it.
DECLARED_ENTRY_RULE = "declared-entry-point"
DECLARED_ENTRY_TAGS = ("mechanism:networked-listener", "role:input-parsing", "trust:user-tainted")
_MAX_DECLARED_SOURCE_BYTES = 16 * 1024 * 1024
_MAX_PARAMETER_TEXT = 8192
_TEMPLATE_ARGUMENTS = r"\s*(?:<(?:[^<>;{}()]|<(?:[^<>;{}()]|<[^<>;{}()]{0,200}>){0,200}>){0,200}>\s*)?"
_NO_KEYWORD = r"(?!(?:if|for|while|switch|catch)\b)"
# What may stand between a parameter list and the body it belongs to.
_BEFORE_BODY = re.compile(
    r"(?:\s|//[^\n]*|/\*.*?\*/|const\b|volatile\b|noexcept\b|override\b|final\b|&)*\{", re.DOTALL)


@dataclass
class _File:
    row: Row
    path: str
    language: str | None
    component_ids: tuple[str, ...]
    subjects: list[dict[str, Any]]
    source_identity: Mapping[str, Any]
    records: list[dict[str, Any]] = field(default_factory=list)   # facet assignments on this file
    inputs: list[Mapping[str, Any]] = field(default_factory=list)  # capability assignments on this file

    def tags(self) -> set[str]:
        return {record["tag"] for record in self.records}


def _matches(pattern: str, tag: str) -> bool:
    return tag.startswith(pattern[:-1]) if pattern.endswith("*") else tag == pattern


def _any(patterns: Iterable[str], tags: Iterable[str]) -> list[str]:
    present = sorted(set(tags))
    return [tag for tag in present if any(_matches(pattern, tag) for pattern in patterns)]


def _lines(data: bytes) -> list[tuple[int, int, int, str]]:
    """``(line_number, start_byte, end_byte, text)`` per line, bytes exact, text decoded for matching."""
    decoded = decode_source_text(data)
    if decoded.encoding not in {UTF_8, WINDOWS_1252}:
        raise SourceEncodingError("UTF-16 source has no byte-exact line table")
    source = SourceFile.from_bytes(data)
    result = []
    for number, start in enumerate(source.line_starts, 1):
        if start == len(data):
            break
        end = source.line_starts[number] if number < source.line_count else len(data)
        raw = data[start:end]
        if raw.endswith(b"\n"):
            raw = raw[:-1].removesuffix(b"\r")
        result.append((number, start, start + len(raw), decoded.decode(raw)))
    return result


def _line_location(location: Mapping[str, Any], line: tuple[int, int, int, str],
                   method: str) -> dict[str, Any]:
    number, start, end, text = line
    return {**location, "start_byte": start, "end_byte": end, "start_line": number,
            "end_line": number, "start_column": 1, "end_column": len(text.encode("utf-16-le")) // 2 + 1,
            "mapping_method": method, "confidence": 1.0}


def _definition_lines(lines: list[tuple[int, int, int, str]], text: str, entry: DeclaredEntryPoint, *,
                      without_class: bool = False) -> Iterator[tuple[int, int, int, str]]:
    """The lines where matching definitions start; calls and declarations without a body do not count.

    ``without_class`` looks for the last name alone, as in a definition inside a class body.
    """
    parts = entry.function.split("::")[-1 if without_class else 0:]
    if not all(piece in text for part in parts for piece in part.split("*")):
        return
    name = rf"{_TEMPLATE_ARGUMENTS}::\s*".join(map(name_regex, parts))
    before = r"\w.>~:" if without_class else r"\w.>~"
    for match in re.finditer(rf"(?<![{before}]){_NO_KEYWORD}{name}{_TEMPLATE_ARGUMENTS}\(", text):
        depth, end = 1, match.end()
        stop = min(len(text), end + _MAX_PARAMETER_TEXT)
        while end < stop and depth:
            depth += {"(": 1, ")": -1}.get(text[end], 0)
            end += 1
        if depth:
            continue
        parameters = text[match.end():end - 1]
        if (isinstance(entry.parameter, str) and entry.parameter
                and not re.search(rf"\b{re.escape(entry.parameter)}\b", parameters)):
            continue
        if _BEFORE_BODY.match(text, end) and entry.matches_parameters(parameters):
            yield lines[text.count("\n", 0, match.start())]


def _declared_tags(entry: DeclaredEntryPoint) -> tuple[tuple[str, ...], str]:
    """The tags of a listed function and their confidence. Only a certain entry shows that outside data arrives."""
    if not entry.certain:
        return ("role:input-parsing",), "low"
    if entry.sender == "local_user":
        return ("role:input-parsing", "trust:user-tainted"), "high"
    return DECLARED_ENTRY_TAGS, "high"


class _Collector:
    def __init__(self, indexes: AcceptedIndexes, scope: Scope, vocabulary: Vocabulary, rules: CapabilityRules,
                 settings: CollationSettings, limit: int) -> None:
        if rules.collation is None:
            raise ValueError("the pinned capability rules carry no collation rules")
        self.indexes, self.scope, self.vocabulary, self.rules = indexes, scope, vocabulary, rules
        self.collation = rules.collation
        self.settings, self.limit = settings, limit
        self.producer = {"name": PRODUCER, "version": rules.sha256}
        self.gaps: list[str] = []
        self.files: dict[str, _File] = {}
        self.skipped: Counter[str] = Counter()
        self.component_inputs: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        self.component_records: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.build_evidence: dict[str, dict[tuple[str, str], Mapping[str, Any]]] = defaultdict(dict)
        self.uncertain_build_components: set[str] = set()
        self.sources: dict[str, str] = {}

    # Records ------------------------------------------------------------------------------------
    def _declared(self, tag: str, subject: Mapping[str, Any], rule_id: str, evidence: list[dict[str, Any]],
                  confidence: str) -> dict[str, Any]:
        return assignment(vocabulary=self.vocabulary, tag=tag, basis="declared", subject=subject,
                          producer={**self.producer, "rule_id": rule_id}, evidence=evidence, confidence=confidence)

    def _derived(self, tag: str, subject: Mapping[str, Any], rule_id: str, derived_from: Iterable[str],
                 evidence: Iterable[Mapping[str, Any]] = (), confidence: str = "high") -> dict[str, Any]:
        return assignment(vocabulary=self.vocabulary, tag=tag, basis="derived", subject=subject,
                          producer={**self.producer, "rule_id": rule_id}, evidence=evidence,
                          derived_from=derived_from, crosswalk_rule=RULE_PREFIX + rule_id, confidence=confidence)

    # Scope --------------------------------------------------------------------------------------
    def resolve_files(self) -> None:
        shards = self.indexes.shards("source")
        if not shards:
            self.gaps.append("collation:no_source_index: accepted source index is unavailable; nothing to collate")
        per_component: Counter[str] = Counter()
        for identity in shards:
            rows, truncated = self.indexes.rows(identity, (EntityKind.SOURCE_FILE.value,), self.limit)
            if truncated:
                self.gaps.append(f"collation:source_bound: source/{identity.get('shard_id')}: {self.limit}")
            for row in sorted(rows, key=lambda item: (str((item.location or {}).get("path", "")), item.identity)):
                if row.location is None:
                    continue
                if row.location.get("target_snapshot") != self.scope.target_snapshot:
                    self.gaps.append(f"collation:foreign_source:{row.identity}: source belongs to another snapshot")
                    continue
                path = str(row.location["path"])
                disposition = self.settings.source_dispositions.classify(path)
                if disposition != FIRST_PARTY:
                    self.skipped[disposition] += 1
                    continue
                subjects = self.scope.subjects("source_file", row.identity, path)
                owners = self.scope.ownership(path).component_ids
                components = tuple(cid for cid in owners
                                   if per_component[cid] < self.settings.max_files_per_component)
                if components != owners:
                    # A full component drops the file only for itself, never for its other owners.
                    self.gaps.append(f"collation:file_bound: {path}: max_files_per_component "
                                     f"{self.settings.max_files_per_component} reached")
                    if not components:
                        continue
                    subjects = [subject for subject in subjects
                                if subject.get("component_id") is None or subject["component_id"] in components]
                for cid in components:
                    per_component[cid] += 1
                language = row.payload.get("language")
                self.files[path] = _File(row, path, language if isinstance(language, str) and language else None,
                                         components, subjects, identity)

    def take_inputs(self, inputs: Iterable[Mapping[str, Any]]) -> None:
        """Capability assignments of the collectors, by first-party file or by component."""
        eligible = {cid for file in self.files.values() for cid in file.component_ids}
        for record in inputs:
            subject = record.get("subject") or {}
            cid = subject.get("component_id")
            if subject.get("project_id") != self.scope.project["logical_id"]:
                continue
            namespace = str(record.get("namespace") or split_tag(record["tag"])[0])
            if namespace in COLLATION_NAMESPACES or namespace == "gap":
                continue
            kind = subject.get("kind")
            path = subject.get("path")
            if isinstance(path, str) and self.settings.source_dispositions.classify(path) != FIRST_PARTY:
                continue
            if isinstance(path, str) and cid is not None and cid not in self.scope.ownership(path).component_ids:
                continue
            if kind in {"source_file", "source_span"} and isinstance(path, str) and path in self.files:
                if cid is None or cid in self.files[path].component_ids:
                    self.files[path].inputs.append(record)
            elif kind == "component" and cid in eligible:
                if subject.get("logical_id") == self.scope.component_subject(cid)["logical_id"]:
                    self.component_inputs[cid].append(record)
            elif kind == "tool_observation" and record.get("basis") == "declared" and isinstance(path, str):
                # A package capability (declared through a manifest or SBOM entry) is a component fact.
                for owner in subject_components(subject):
                    if owner in eligible and owner in self.scope.ownership(path).component_ids:
                        self.component_inputs[owner].append(record)

    # Lexical and path facts -----------------------------------------------------------------------
    def _language_tag(self, file: _File) -> str | None:
        return self.rules.languages.get(file.language) if file.language else None

    def lexical_facts(self) -> None:
        for path in sorted(self.files):
            file = self.files[path]
            self._path_facts(file)
            lang = self._language_tag(file)
            applicable = [rule for rule in self.collation.lexical_rules
                          if lang is not None and ("languages" not in rule or lang in rule["languages"])]
            if lang is None:
                continue
            if not applicable:
                self.gaps.append(f"collation:no_lexical_rules:{lang}: {path}")
                continue
            size = int(file.row.payload.get("size_bytes") or (file.row.location or {}).get("end_byte") or 0)
            if size > self.settings.max_source_bytes_per_file:
                self.gaps.append(f"collation:source_unread:{path}: {size} bytes exceeds "
                                 f"max_source_bytes_per_file {self.settings.max_source_bytes_per_file}")
                continue
            try:
                data = self.indexes.source_bytes(file.row.location)
            except (OSError, ValueError, TypeError, KeyError) as exc:
                self.gaps.append(f"collation:source_unread:{path}: {exc}")
                continue
            if len(data) > self.settings.max_source_bytes_per_file:
                self.gaps.append(f"collation:source_unread:{path}: {len(data)} bytes exceeds "
                                 f"max_source_bytes_per_file {self.settings.max_source_bytes_per_file}")
                continue
            try:
                lines = _lines(data)
            except UnicodeError:
                self.gaps.append(f"collation:source_unread:{path}: source is not decodable text")
                continue
            texts = [line[3] for line in lines]
            code = code_lines(texts) if any("code_only" in rule for rule in applicable) else texts
            for rule in applicable:
                searched = code if "code_only" in rule else texts
                requires = self.collation.requires.get(rule["id"], ())
                if requires and not any(pattern.search(text) for text in searched for pattern in requires):
                    continue
                patterns = self.collation.patterns[rule["id"]]
                hits = [line for line, text in zip(lines, searched, strict=True)
                        if any(pattern.search(text) for pattern in patterns)]
                if not hits:
                    continue
                number = hits[0][0]
                location = _line_location(file.row.location, hits[0], "collation-lexical")
                evidence = [{**_evidence(file.row, file.source_identity), "rule": rule["id"],
                             "match_count": len(hits), "span": {"start_line": number, "end_line": number},
                             "location": location}]
                confidence = rule.get("confidence", "medium" if rule["kind"] == "identifier" else "high")
                for tag in rule["emit"]:
                    for subject in file.subjects:
                        file.records.append(self._declared(tag, subject, rule["id"], evidence, confidence))

    def declared_entry_points(self, entries: Iterable[DeclaredEntryPoint]) -> None:
        """Tag the files of the functions the operator listed; a function that is not found is a gap."""
        entries = list(entries)
        self._declared_families([entry for entry in entries if entry.is_family])
        for entry in entries:
            if entry.is_family:
                continue
            label = f"collation:declared_entry_point_unresolved:{entry.path}:{entry.function}"
            file = self.files.get(entry.path)
            if file is None:
                self.gaps.append(f"{label}: the file is not a first-party source file of this review")
                continue
            try:
                data = self.indexes.source_bytes(file.row.location)
                if len(data) > _MAX_DECLARED_SOURCE_BYTES:
                    raise ValueError(f"{len(data)} bytes exceeds {_MAX_DECLARED_SOURCE_BYTES}")
                lines = _lines(data)
                line = next(_definition_lines(lines, "\n".join(line[3] for line in lines), entry), None)
            except (OSError, ValueError, TypeError, KeyError) as exc:
                self.gaps.append(f"{label}: the source could not be read: {exc}")
                continue
            if line is None:
                self.gaps.append(f"{label}: the file has no such function definition"
                                 + (f" with a parameter {entry.parameter}" if isinstance(entry.parameter, str)
                                    and entry.parameter else "")
                                 + (f" with a parameter of type {entry.parameter_type}" if entry.parameter_type else ""))
                continue
            self._tag_declared(file, entry, [line])

    def _declared_families(self, entries: list[DeclaredEntryPoint]) -> None:
        """Tag every definition that an entry with a wildcard matches, up to a limit. Each file is read once."""
        paths = {entry.path: entry for entry in entries}
        found: Counter[int] = Counter()
        in_class: dict[int, list[str]] = defaultdict(list)
        for path in sorted(self.files) if entries else ():
            file = self.files[path]
            matching = {pattern for pattern, entry in paths.items()
                        if entry.matches_path(path) and (file.language is not None or "*" not in pattern)}
            wanted = [number for number, entry in enumerate(entries)
                      if entry.path in matching and found[number] <= MAX_FAMILY]
            if not wanted:
                continue
            try:
                data = self.indexes.source_bytes(file.row.location)
                if len(data) > _MAX_DECLARED_SOURCE_BYTES:
                    raise ValueError(f"{len(data)} bytes exceeds {_MAX_DECLARED_SOURCE_BYTES}")
                lines = _lines(data)
            except (OSError, ValueError, TypeError, KeyError) as exc:
                self.gaps.append(f"collation:declared_entry_point_source_unread:{path}: {exc}")
                continue
            text = "\n".join(line[3] for line in lines)
            for number in wanted:
                entry = entries[number]
                hits = list(islice(_definition_lines(lines, text, entry), MAX_FAMILY + 1 - found[number]))
                kept = hits[:MAX_FAMILY - found[number]]
                found[number] += len(hits)
                if kept:
                    self._tag_declared(file, entry, kept)
                if "::" in entry.function and not entry.function.endswith("::*"):
                    in_class[number] += (f"{path}:{line[0]}"
                                         for line in _definition_lines(lines, text, entry, without_class=True))
        for number, entry in enumerate(entries):
            label = f"{entry.path}:{entry.function}"
            if found[number] > MAX_FAMILY:
                self.gaps.append(f"collation:declared_entry_point_bound:{label}: "
                                 f"more than {MAX_FAMILY} definitions match, and only the first {MAX_FAMILY} are marked")
            elif not found[number]:
                self.gaps.append(f"collation:declared_entry_point_unresolved:{label}: "
                                 "no first-party source file has a matching function definition")
            if places := in_class[number]:
                self.gaps.append(
                    f"collation:declared_entry_point_in_class:{label}: {len(places)} definitions of the same name have no "
                    f"class name in front and are not marked, the first at {places[0]}")

    def _tag_declared(self, file: _File, entry: DeclaredEntryPoint, lines: list[tuple[int, int, int, str]]) -> None:
        stated = {**({"sender": entry.sender} if entry.sender != "unknown" else {}),
                  **({} if entry.certain else {"certain": False})}
        evidence = [{**_evidence(file.row, file.source_identity), "rule": DECLARED_ENTRY_RULE,
                     "declared_by": "operator", "function": entry.function, **stated,
                     "span": {"start_line": line[0], "end_line": line[0]},
                     "location": _line_location(file.row.location, line, "collation-declared")} for line in lines]
        tags, confidence = _declared_tags(entry)
        for tag in tags:
            for subject in file.subjects:
                file.records.append(self._declared(tag, subject, DECLARED_ENTRY_RULE, evidence, confidence))

    def _path_facts(self, file: _File) -> None:
        name = PurePosixPath(file.path).name
        for rule in self.collation.path_rules:
            prefixes = tuple(rule.get("prefixes", ()))
            if prefixes and not file.path.startswith(prefixes):
                continue
            names, suffixes = rule.get("names", ()), tuple(rule.get("suffixes", ()))
            if (names or suffixes) and not (name in names or (suffixes and name.endswith(suffixes))):
                continue
            evidence = [{**_evidence(file.row, file.source_identity), "rule": rule["id"]}]
            for tag in rule["emit"]:
                for subject in file.subjects:
                    file.records.append(self._declared(tag, subject, rule["id"], evidence, "high"))

    # Derivation -----------------------------------------------------------------------------------
    def _apply_tag_rules(self, inputs: list[Mapping[str, Any]], subjects: list[Mapping[str, Any]],
                         out: list[dict[str, Any]]) -> None:
        for rule in self.collation.tag_rules:
            matched = [record for record in inputs
                       if any(_matches(pattern, record["tag"]) for pattern in rule["inputs"])]
            if not matched:
                continue
            ids = sorted({record["assignment_id"] for record in matched})
            for tag in rule["emit"]:
                for subject in subjects:
                    out.append(self._derived(tag, subject, rule["id"], ids))

    def _apply_facet_rules(self, records: list[dict[str, Any]], subjects: list[Mapping[str, Any]]) -> None:
        """Facet-to-facet rules to a fixed point; a rule resting on absence records its condition."""
        for _round in range(len(self.collation.facet_rules) + 1):
            present = {record["tag"] for record in records}
            added = False
            for rule in self.collation.facet_rules:
                hit = _any(rule["any_of"], present)
                if not hit or _any(rule.get("none_of", ()), present):
                    continue
                ids = sorted({record["assignment_id"] for record in records if record["tag"] in hit})
                evidence = ([{"ref": RULE_PREFIX + rule["id"], "condition": {"any_of": list(rule["any_of"]),
                              "none_of": list(rule["none_of"])}, "rests_on_absence": True}]
                            if rule.get("none_of") else ())
                confidence = "medium" if rule.get("none_of") else "high"
                for tag in rule["emit"]:
                    if tag in present:
                        continue
                    for subject in subjects:
                        records.append(self._derived(tag, subject, rule["id"], ids, evidence, confidence))
                    present.add(tag)
                    added = True
            if not added:
                return

    def derive_files(self) -> None:
        for path in sorted(self.files):
            file = self.files[path]
            self._apply_tag_rules([*file.inputs, *file.records], file.subjects, file.records)
            self._apply_facet_rules(file.records, file.subjects)
            file.records = merge_assignments(file.records)

    # Component roll-up and target class -----------------------------------------------------------
    def _build_points(self) -> dict[str, set[str]]:
        kinds: dict[str, set[str]] = defaultdict(set)
        shards = self.indexes.shards("build")
        eligible = {cid for file in self.files.values() for cid in file.component_ids}
        units: dict[str, list[tuple[set[str], Mapping[str, Any]]]] = defaultdict(list)
        artifacts = []
        for identity in shards:
            rows, truncated = self.indexes.rows(
                identity, (EntityKind.BUILD_ACTION.value, EntityKind.LIBRARY.value, EntityKind.EXECUTABLE.value),
                self.limit)
            if truncated:
                self.gaps.append(f"collation:build_bound: build/{identity.get('shard_id')}: {self.limit}")
            for row in rows:
                if row.kind != EntityKind.BUILD_ACTION.value:
                    artifacts.append((row, identity))
                    continue
                unit_id, root = row.payload.get("build_unit_id"), row.payload.get("root")
                if (isinstance(unit_id, str) and isinstance(root, str)
                        and self.settings.source_dispositions.classify(root) == FIRST_PARTY):
                    owners = set(self.scope.ownership(root).component_ids) & eligible
                    units[unit_id].append((owners, _evidence(row, identity)))
                for point in row.payload.get("build_points") or ():
                    if not isinstance(point, Mapping):
                        continue
                    kind = str(point.get("kind") or "")
                    for source in point.get("sources") or ():
                        if not isinstance(source, str) or source not in self.files:
                            continue
                        for cid in self.files[source].component_ids:
                            kinds[cid].add(kind)
                            self.build_evidence[cid][(row.identity, identity["sha256"])] = _evidence(row, identity)
        for row, identity in artifacts:
            payload = row.payload
            # Workspace paths are not source ownership. Bind produced first-party artifacts
            # through the cataloged build unit, never by their output directory or filename.
            if (payload.get("artifact_origin") != "build-output"
                    or payload.get("scope_role") not in {None, "unknown", "target_source", "deliverable"}
                    or payload.get("mapping_confidence") != 1.0):
                continue
            unit_id = payload.get("build_unit_id")
            bindings = units.get(unit_id, ()) if isinstance(unit_id, str) else ()
            owners = {cid for bound, _ in bindings for cid in bound}
            if len(owners) != 1:
                self.gaps.append(f"collation:build_scope_unresolved:{row.identity}: "
                                 "artifact has no unambiguous eligible catalog build unit")
                continue
            cid = next(iter(owners))
            if payload.get("scope_role") not in {"target_source", "deliverable"}:
                self.uncertain_build_components.add(cid)
                self.gaps.append(f"collation:build_scope_unresolved:{row.identity}: "
                                 "artifact delivery scope does not establish a first-party build kind")
                continue
            kind = str(payload.get("kind") or "").replace("-", "_")
            kinds[cid].add(kind)
            for evidence in [_evidence(row, identity), *(evidence for _, evidence in bindings)]:
                self.build_evidence[cid][(evidence["ref"], evidence["index_sha256"])] = evidence
        self.sources["build"] = "available" if any(kinds.values()) else "unavailable"
        if self.sources["build"] == "unavailable":
            self.gaps.append("collation:no_build_facts: no eligible build classification facts")
        return kinds

    def _document_facts(self) -> None:
        shards = self.indexes.shards("documents")
        eligible = {cid for file in self.files.values() for cid in file.component_ids}
        found = False
        grouped: dict[tuple[str, str], dict[tuple[str, str], dict[str, Any]]] = defaultdict(dict)
        for identity in shards:
            rows, truncated = self.indexes.rows(identity, (EntityKind.DOCUMENT_RECORD.value,), self.limit)
            if truncated:
                self.gaps.append(f"collation:documents_bound: documents/{identity.get('shard_id')}: {self.limit}")
            for row in sorted(rows, key=lambda item: item.identity):
                found = True
                tag = DOCUMENT_MECHANISMS.get(str(row.payload.get("document_kind") or ""))
                path = (row.location or {}).get("path") or row.payload.get("path")
                if (tag is None or not isinstance(path, str)
                        or (row.location is not None
                            and row.location.get("target_snapshot") != self.scope.target_snapshot)
                        or self.settings.source_dispositions.classify(path) != FIRST_PARTY):
                    continue
                ev = {**_evidence(row, identity), "rule": "document-interface"}
                ev_key = (str(ev["ref"]), str(ev["index_sha256"]))
                for cid in self.scope.ownership(path).component_ids:
                    if cid in eligible and self.scope.component_subject(cid) is not None:
                        grouped[(cid, tag)][ev_key] = ev
        for (cid, tag), evidence_map in sorted(grouped.items()):
            subject = self.scope.component_subject(cid)
            if subject is None:
                continue
            bounded = [evidence_map[key] for key in sorted(evidence_map)[:_MAX_COMPONENT_EVIDENCE]]
            self.component_records[cid].append(
                self._declared(tag, subject, "document-interface", bounded, "high")
            )
        self.sources["documents"] = "available" if found else "unavailable"
        if not found:
            self.gaps.append("collation:no_documents: no accepted target document (OpenAPI, protobuf, AsyncAPI, "
                             "GraphQL) establishes an interface")

    def derive_components(self) -> list[dict[str, Any]]:
        kinds = self._build_points()
        self._document_facts()
        self.sources["graph"] = "available" if self.indexes.shards("graph") else "unavailable"
        if self.sources["graph"] == "unavailable":
            self.gaps.append("collation:no_graph_facts: accepted graph index is unavailable; facets rest on "
                             "lexical, path, package and document facts")
        files_by_component: dict[str, list[_File]] = defaultdict(list)
        for file in self.files.values():
            for cid in dict.fromkeys(file.component_ids):
                files_by_component[cid].append(file)
        summaries = []
        for component in self.scope.components:
            cid = component["component_id"]
            subject = self.scope.component_subject(cid)
            if subject is None:
                continue
            files = list(files_by_component.get(cid, ()))
            records = self.component_records[cid]
            if not files:
                self.gaps.append(f"collation:no_first_party_files:{cid}: the component has no first-party source "
                                 "file; it receives no facet or target class")
                summaries.append({"component_id": cid, "file_count": 0, "facets": [], "target_classes": [],
                                  "build_point_kinds": sorted(kinds.get(cid, ()))})
                continue
            by_tag: dict[str, set[str]] = defaultdict(set)
            for file in files:
                for record in file.records:
                    by_tag[record["tag"]].add(record["assignment_id"])
            for tag in sorted(by_tag):
                records.append(self._derived(tag, subject, "component-rollup", sorted(by_tag[tag])))
            self._apply_tag_rules(self.component_inputs.get(cid, []), [subject], records)
            records[:] = _coalesce_component_records(self.vocabulary, records)
            self._apply_facet_rules(records, [subject])
            self._target_class(cid, subject, files, records, kinds.get(cid, set()))
            self.component_records[cid] = merge_assignments(_coalesce_component_records(self.vocabulary, records))
            summaries.append({
                "component_id": cid, "file_count": len(files),
                "facets": sorted({r["tag"] for r in self.component_records[cid]
                                  if r["namespace"] in FACET_NAMESPACES}),
                "target_classes": sorted({r["tag"] for r in self.component_records[cid]
                                          if r["namespace"] == TARGET_NAMESPACE}),
                "build_point_kinds": sorted(kinds.get(cid, ()))})
        return summaries

    def _target_class(self, cid: str, subject: Mapping[str, Any], files: list[_File],
                      records: list[dict[str, Any]], build_kinds: set[str]) -> None:
        inputs = [*records, *self.component_inputs.get(cid, ()),
                  *(record for file in files for record in file.inputs
                    if record["subject"].get("component_id") in {None, cid})]
        present = {record["tag"] for record in inputs}
        classes: list[tuple[str, str, list[str], list[Mapping[str, Any]], str]] = []
        for rule in self.collation.target_rules:
            hit = _any(rule["any_of"], present)
            if hit and not _any(rule.get("none_of", ()), present):
                ids = sorted({r["assignment_id"] for r in inputs if r["tag"] in hit})
                evidence = ([{"ref": RULE_PREFIX + rule["id"], "condition": {"any_of": list(rule["any_of"]),
                              "none_of": list(rule["none_of"])}, "rests_on_absence": True}]
                            if rule.get("none_of") else [])
                for tag in rule["emit"]:
                    classes.append((tag, rule["id"], ids, evidence, "medium" if rule.get("none_of") else "high"))
        mechanisms = sorted(tag for tag in present if tag.startswith(MECHANISM_PREFIX))
        glue = [file for file in files if "role:build-glue" in file.tags()]
        tests = [file for file in files if "role:test" in file.tags()]
        if len(glue) == len(files):
            ids = sorted({r["assignment_id"] for file in glue for r in file.records if r["tag"] == "role:build-glue"})
            classes.append(("target:build-tooling", "target-build-tooling", ids, [], "high"))
        elif len(tests) + len(glue) == len(files) and tests:
            ids = sorted({r["assignment_id"] for file in tests for r in file.records if r["tag"] == "role:test"})
            classes.append(("target:test-only", "target-test-only", ids, [], "high"))
        elif not classes and not mechanisms:
            if cid in self.uncertain_build_components:
                self.gaps.append(f"collation:target_class_unresolved:{cid}: "
                                 "build artifacts have unresolved first-party scope")
                return
            if not build_kinds:
                # OWASP marks most controls "not applicable" for a library, so it is never a default.
                self.gaps.append(f"collation:target_class_unresolved:{cid}: no entry mechanism was found and no "
                                 "known build output shows whether the component is a program or a library")
                return
            if build_kinds <= LIBRARY_KINDS:
                evidence = [{"ref": RULE_PREFIX + "target-library",
                             "condition": {"build_point_kinds": sorted(build_kinds), "mechanisms": []},
                             "rests_on_absence": False},
                            *(value for _, value in sorted(self.build_evidence.get(cid, {}).items()))]
                ids = sorted({r["assignment_id"] for r in records})
                if ids:
                    classes.append(("target:library", "target-library", ids, evidence, "high"))
                else:
                    self.gaps.append(f"collation:target_class_unresolved:{cid}: no facet on any first-party file")
                    return
        if not classes:
            self.gaps.append(f"collation:target_class_unresolved:{cid}: no target rule fired "
                             f"(mechanisms={mechanisms})")
            return
        for tag, rule_id, ids, evidence, confidence in classes:
            records.append(self._derived(tag, subject, rule_id, ids, evidence, confidence))

    # Output ----------------------------------------------------------------------------------------
    def document(self, components: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "schema": COLLATION_SCHEMA, "target_snapshot": self.scope.target_snapshot,
            "vocabulary_sha256": self.vocabulary.sha256, "capability_rules_sha256": self.rules.sha256,
            "settings": self.settings.record(),
            "files": [{"path": path, "component_ids": list(file.component_ids), "language": file.language,
                       "facets": sorted({r["tag"] for r in file.records}),
                       "assignment_ids": sorted({r["assignment_id"] for r in file.records})}
                      for path, file in sorted(self.files.items())],
            "skipped_dispositions": dict(sorted(self.skipped.items())),
            "components": components, "sources": dict(sorted(self.sources.items())),
            "gaps": sorted(set(self.gaps)),
        }


def _coalesce_component_records(vocabulary: Vocabulary,
                                records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse duplicate component-subject assignments by `(subject, tag, basis, producer/rule)`."""
    passthrough: list[dict[str, Any]] = []
    grouped: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        subject = record.get("subject") or {}
        if subject.get("kind") != "component":
            passthrough.append(record)
            continue
        producer = record.get("producer") or {}
        key = (
            subject.get("logical_id"),
            subject.get("component_id"),
            record["tag"],
            record["basis"],
            producer.get("name"),
            producer.get("rule_id"),
            record.get("flow_role"),
            record.get("crosswalk_rule"),
            record.get("crosswalk_sha256"),
        )
        grouped[key].append(record)
    coalesced: list[dict[str, Any]] = list(passthrough)
    for group in grouped.values():
        first = group[0]
        if len(group) == 1 and len(first.get("evidence", ())) <= _MAX_COMPONENT_EVIDENCE:
            coalesced.append(first)
            continue
        evidence_by_key: dict[bytes, tuple[tuple[str, str, str], Mapping[str, Any]]] = {}
        derived_ids: set[str] = set()
        for item in group:
            derived_ids.update(item.get("derived_from", ()))
            for ev in item.get("evidence", ()):
                encoded = canonical_json(ev)
                sort_key = (
                    str(ev.get("ref", "")),
                    str(ev.get("index_sha256", "")),
                    encoded.decode("utf-8"),
                )
                evidence_by_key[encoded] = (sort_key, ev)
        bounded_evidence = [
            ev for _, ev in sorted(evidence_by_key.values(), key=lambda pair: pair[0])[:_MAX_COMPONENT_EVIDENCE]
        ]
        confidence = max(
            (str(item.get("confidence", "high")) for item in group),
            key=lambda level: _CONFIDENCE_RANK.get(level, 0),
        )
        coalesced.append(assignment(
            vocabulary=vocabulary,
            tag=first["tag"],
            basis=first["basis"],
            subject=first["subject"],
            producer=first["producer"],
            evidence=bounded_evidence,
            derived_from=sorted(derived_ids),
            confidence=confidence,
            flow_role=first.get("flow_role"),
            crosswalk_rule=first.get("crosswalk_rule"),
            crosswalk_sha256=first.get("crosswalk_sha256"),
        ))
    return coalesced


def collect_facets(indexes: AcceptedIndexes, scope: Scope, vocabulary: Vocabulary, rules: CapabilityRules,
                   settings: CollationSettings, inputs: Iterable[Mapping[str, Any]], limit: int,
                   declared: Iterable[DeclaredEntryPoint] = ()) -> tuple[list[dict[str, Any]], list[str], dict[str, Any]]:
    """Facet and target assignments for the first-party files and components of the accepted scope.

    Returns ``(records, gaps, document)``: the validated ``tag-assignment/1`` records, the named gaps
    and the ``collation-pass/1`` summary document. Deterministic for the same accepted manifest,
    pinned taxonomy, settings and input assignments, whatever order the inputs arrive in.
    """
    collector = _Collector(indexes, scope, vocabulary, rules, settings, limit)
    collector.resolve_files()
    collector.take_inputs(sorted(inputs, key=lambda record: record["assignment_id"]))
    collector.lexical_facts()
    collector.declared_entry_points(declared)
    collector.derive_files()
    components = collector.derive_components()
    records = merge_assignments([*(record for file in collector.files.values() for record in file.records),
                                 *(record for cid in sorted(collector.component_records)
                                   for record in collector.component_records[cid])])
    gaps = sorted(set(collector.gaps))
    return records, gaps, collector.document(components)


__all__ = ["COLLATION_SCHEMA", "DOCUMENT_MECHANISMS", "LIBRARY_KINDS", "PRODUCER", "collect_facets"]
