"""Weakness ids a scanner puts in SARIF tags: the one reader for security tagging and review leads.

CodeQL names a rule's weaknesses only in ``rule.properties.tags``: ``external/cwe/cwe-190`` in its own query packs
and ``external/cert/id/mem50-cpp`` in the CERT C++ pack, whose rules name no CWE. Other SARIF tools use the same
place on the rule or on the result (``CWE-78: ...``). Tag text is data; a tag that is no weakness id is skipped.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
import re
from typing import Any

_CERT_SEVERITY = "external/cert/severity/"


def normalize_cwe(value: str) -> str | None:
    """``CWE-079``, ``external/cwe/cwe-079``, and ``cwe:79`` all become ``cwe:79``."""
    match = re.fullmatch(r"(?:external/cwe/)?cwe[-:_ ]?0*([1-9][0-9]{0,4})", str(value).strip(), re.I)
    return f"cwe:{match.group(1)}" if match else None


def normalize_cert(value: str) -> str | None:
    """``MEM30-C``, clang-tidy ``cert-err58-cpp`` and CodeQL ``external/cert/id/mem50-cpp`` become
    ``cert-c:mem30-c`` / ``cert-cpp:err58-cpp`` / ``cert-cpp:mem50-cpp``."""
    match = re.fullmatch(r"(?:external/cert/id/|cert-)?([a-z]{3})([0-9]{2})-(c|cpp)", str(value).strip().lower())
    if match is None:
        return None
    category, number, language = match.groups()
    return f"cert-{language}:{category}{number}-{language}"


def cwe_candidates(value: Any, *, allow_bare_int: bool = False) -> list[str]:
    """The ``cwe:N`` ids a producer value holds: a tag, a labelled id, a number, or a list or mapping of them."""
    if isinstance(value, bool) or value is None:
        return []
    if isinstance(value, int):
        tag = normalize_cwe(f"CWE-{value}") if value > 0 else None
        return [tag] if tag else []
    if isinstance(value, Mapping):
        return cwe_candidates(value.get("id") or value.get("cwe_id") or value.get("cwe"), allow_bare_int=True)
    if isinstance(value, (list, tuple, set)):
        found: list[str] = []
        for item in value:
            found.extend(cwe_candidates(item, allow_bare_int=allow_bare_int))
        return found
    if not isinstance(value, str):
        return []
    text = value.strip()
    if not text:
        return []
    if allow_bare_int and text.isdigit() and int(text) > 0:
        tag = normalize_cwe(f"CWE-{int(text)}")
        return [tag] if tag else []
    lowered = text.lower()
    if lowered.startswith(("external/cwe/", "cwe")):
        direct = normalize_cwe(text)
        if direct is not None:
            return [direct]
        if re.match(r"(?i)^cwe-\d+\s*:", text):
            prefixed = normalize_cwe(text.split(":", 1)[0])
            if prefixed is not None:
                return [prefixed]
    return []


def _properties(payload: Mapping[str, Any]) -> Iterator[Mapping[str, Any]]:
    for container in (payload.get("rule"), payload):
        properties = container.get("properties") if isinstance(container, Mapping) else None
        if isinstance(properties, Mapping):
            yield properties


def property_cwes(payload: Mapping[str, Any]) -> tuple[str, ...]:
    """The ``cwe:N`` ids in the SARIF property bags of an observation's rule and result."""
    found: set[str] = set()
    for properties in _properties(payload):
        found.update(cwe_candidates(properties.get("tags")))
        found.update(cwe_candidates(properties.get("cwe"), allow_bare_int=True))
    return tuple(sorted(found))


def cert_severity(payload: Mapping[str, Any]) -> str | None:
    """``high``, ``medium`` or ``low`` as the CERT page of the rule says (``external/cert/severity/high``).

    It rates the guideline and not the finding, so it is no severity that the tool reported.
    """
    tags = {tag.strip().lower() for properties in _properties(payload)
            if isinstance(values := properties.get("tags"), (list, tuple)) for tag in values if isinstance(tag, str)}
    return next((level for level in ("high", "medium", "low") if _CERT_SEVERITY + level in tags), None)


def cert_rules(payload: Mapping[str, Any], rule_id: str) -> tuple[str, ...]:
    """The CERT rules an observation names in its tags, its rule id or its ``rule_mapping``."""
    values: list[Any] = [rule_id]
    if "cert" in rule_id.lower():
        values.extend(re.split(r"[./:]+", rule_id))
    for properties in _properties(payload):
        tags = properties.get("tags")
        if isinstance(tags, (list, tuple)):
            values.extend(tags)
    mapping = payload.get("rule_mapping")
    if isinstance(mapping, Mapping):
        for name in ("cert", "cert_also"):
            raw = mapping.get(name)
            values.extend(raw if isinstance(raw, (list, tuple, set)) else (raw,))
    return tuple(sorted({rule for value in values if isinstance(value, str)
                         and (rule := normalize_cert(value)) is not None}))


def cert_severity_tag(payload: Mapping[str, Any]) -> str | None:
    """``high``, ``medium`` or ``low`` from ``external/cert/severity/*``; the highest when the tags name several.

    The rule's author rates the CERT rule with it, not the finding: it is no severity the tool reported.
    """
    named = {tag.strip().lower() for properties in _properties(payload)
             if isinstance(tags := properties.get("tags"), (list, tuple)) for tag in tags if isinstance(tag, str)}
    return next((level for level in ("high", "medium", "low") if f"external/cert/severity/{level}" in named), None)
