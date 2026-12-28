"""Decide which rules of a CodeQL query set are worth running.

A rule runs when its own metadata rates it at or above the minimum level and the curated list in
``rules/codeql-triage/`` does not leave it out by name. The application reads the settings and the
list and stages the resulting policy; the staged runner applies it inside the CodeQL container.
Everything the container uses here is standard library alone.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any


# The schema names the rating rules too: change it when a rule would be rated differently.
POLICY_SCHEMA = "appsec-review/codeql-query-policy/1"
POLICY_NAME = "query-policy.json"
STAGED_NAME = "query_policy.py"
SELECTION_SCHEMA = "appsec-review/codeql-query-selection/1"
SELECTION_NAME = "query-selection.json"
SELECTION_BYTES_LIMIT = 4 * 1024 * 1024
RULE_LIST_SCHEMA = "appsec-review/codeql-rule-triage/1"
RULE_LIST_PATH = "rules/codeql-triage/excluded-rules.toml"

RATINGS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
ALL = "ALL"
LEVELS = (*RATINGS, ALL)
DEFAULT_LEVEL = "HIGH"
UNRATED = "UNRATED"
# Metric and diagnostic queries describe the analysis itself and always run.
DIAGNOSTIC = "DIAGNOSTIC"
# A rule whose metadata cannot be read always runs, and is named in the record.
UNREADABLE = "UNREADABLE"
BELOW_LEVEL, BY_NAME = "below_minimum_level", "excluded_by_name"
CATEGORIES = ("stylistic", "design_tradeoff", "duplicate")
# CodeQL's names for the kinds of local input a rule can treat as untrusted besides remote input.
THREAT_MODELS = ("commandargs", "database", "environment", "file", "local", "stdin", "windows-registry")

_ALERT_KINDS = {"problem", "path-problem"}
_HEADER_BYTES = 256 * 1024
_HEADER = re.compile(r"\A\s*(?:(?://[^\n]*\n|/\*(?!\*).*?\*/)\s*)*/\*\*(.*?)\*+/", re.DOTALL)
_TAG_LINE = re.compile(r"@([A-Za-z][\w.\-]*)(?:\s+(.*))?\Z")
_RULE_ID = re.compile(r"[a-z]+(?:/[a-z0-9][a-z0-9.\-]*)+")
_CERT_SEVERITY = "external/cert/severity/"


def parse_level(value: Any) -> str:
    if not isinstance(value, str) or value.upper() not in LEVELS:
        raise ValueError("minimum_codeql_query_level must be one of " + ", ".join(LEVELS))
    return value.upper()


def parse_threat_models(value: Any) -> tuple[str, ...]:
    if (not isinstance(value, (list, tuple)) or not all(isinstance(item, str) for item in value)
            or not set(value) <= set(THREAT_MODELS) or len(set(value)) != len(value)):
        raise ValueError("CodeQL threat models must be a list of different names from " + ", ".join(THREAT_MODELS))
    return tuple(sorted(value))


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def load_rule_list(path: Path) -> dict[str, list[dict[str, str]]]:
    """The curated list, by language. Application side only: the container's Python may be older."""
    import tomllib
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    languages = document.get("languages")
    if document.get("schema") != RULE_LIST_SCHEMA or not isinstance(languages, dict):
        raise ValueError("CodeQL rule triage list is invalid")
    seen: set[str] = set()
    for language, entries in languages.items():
        if not isinstance(entries, list):
            raise ValueError(f"CodeQL rule triage list is invalid: {language}")
        for entry in entries:
            if (not isinstance(entry, dict) or not {"id", "severity", "category", "reason"} <= set(entry)
                    or set(entry) - {"id", "standard", "severity", "category", "reason"}
                    or not all(isinstance(value, str) and value.strip() and "\n" not in value and "|" not in value
                               for value in entry.values())
                    or not _RULE_ID.fullmatch(entry["id"]) or entry["id"] in seen
                    or entry["severity"] not in (*RATINGS, UNRATED) or entry["category"] not in CATEGORIES):
                raise ValueError(f"CodeQL rule triage entry is invalid: {language}: {entry!r}"[:400])
            seen.add(entry["id"])
    return languages


def build_policy(level: str, language: str, rules: Mapping[str, Sequence[Mapping[str, str]]],
                 threat_models: Sequence[str] = ()) -> dict[str, Any]:
    """What one language's query sets run by. Part of the query identity, so results are never reused
    under another level, list or threat model; other languages' entries are left out so they do not
    matter here, and so is an empty list of extra threat models."""
    level = parse_level(level)
    excluded = [] if level == ALL else [dict(entry) for entry in rules.get(language, ())]
    return {"schema": POLICY_SCHEMA, "minimum_level": level, "language": language, "excluded_rules": excluded,
            "excluded_rules_sha256": hashlib.sha256(_canonical(excluded)).hexdigest(),
            **({"threat_models": list(parse_threat_models(threat_models))} if threat_models else {})}


def read_policy(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(value, dict) or value.get("schema") != POLICY_SCHEMA
            or value.get("minimum_level") not in LEVELS or not isinstance(value.get("excluded_rules"), list)
            or hashlib.sha256(_canonical(value["excluded_rules"])).hexdigest()
            != value.get("excluded_rules_sha256")):
        raise ValueError("CodeQL query policy is invalid")
    parse_threat_models(value.get("threat_models", ()))
    return value


def metadata(text: str) -> dict[str, str]:
    """The ``@name value`` pairs of a query's QLDoc header; a value may span lines."""
    header = _HEADER.match(text.lstrip("\ufeff"))
    values: dict[str, list[str]] = {}
    current: list[str] | None = None
    for raw in header.group(1).splitlines() if header else ():
        line = re.sub(r"^\s*\*+", "", raw).strip()
        tag = _TAG_LINE.match(line)
        if tag:
            current = values.setdefault(tag.group(1), [])
            line = (tag.group(2) or "").strip()
        if current is not None and line:
            current.append(line)
    return {name: " ".join(parts) for name, parts in values.items()}


def rate(values: Mapping[str, str]) -> str:
    """A rule's rating from its own metadata."""
    kind, tags = values.get("kind"), values.get("tags", "").split()
    if not kind or not values.get("id"):
        return UNREADABLE
    if kind not in _ALERT_KINDS or {"summary", "telemetry"} & set(tags):
        return DIAGNOSTIC
    if "security-severity" in values:
        try:
            score = float(values["security-severity"].strip("\"'"))
        except ValueError:
            return UNREADABLE
        if not math.isfinite(score) or score < 0:
            return UNREADABLE
        return ("CRITICAL" if score >= 9.0 else "HIGH" if score >= 7.0 else "MEDIUM" if score >= 4.0
                else "LOW" if score > 0 else UNRATED)
    return next((rating for rating in ("HIGH", "MEDIUM", "LOW")
                 if _CERT_SEVERITY + rating.lower() in tags), UNRATED)


def _name(path: str) -> str:
    return "/".join(re.sub(r"\.ql$", "", path.replace("\\", "/")).split("/")[-3:])


def select(paths: Sequence[str], policy: Mapping[str, Any]) -> tuple[list[str], dict[str, Any]]:
    """The query files of a set that run, and the record of the others."""
    level = policy["minimum_level"]
    allowed = set(RATINGS[:RATINGS.index(level) + 1]) if level != ALL else {*RATINGS, UNRATED}
    allowed |= {DIAGNOSTIC, UNREADABLE}
    named = {entry["id"]: entry for entry in policy["excluded_rules"]}
    keep: list[str] = []
    counts = dict.fromkeys((*RATINGS, UNRATED, DIAGNOSTIC, UNREADABLE), 0)
    left_out: list[dict[str, str]] = []
    unreadable: list[str] = []
    for path in paths:
        try:
            with open(path, "rb") as stream:
                values = metadata(stream.read(_HEADER_BYTES).decode("utf-8", errors="replace"))
        except OSError:
            values = {}
        rating, rule = rate(values), values.get("id", "")
        entry = named.get(rule)
        if entry is not None:
            left_out.append({"rule": rule, "query": _name(path), "rating": rating, "reason": BY_NAME,
                             **{key: entry[key] for key in ("standard", "category") if key in entry},
                             "explanation": entry["reason"]})
        elif rating not in allowed:
            left_out.append({"rule": rule, "query": _name(path), "rating": rating, "reason": BELOW_LEVEL})
        else:
            keep.append(path)
            counts[rating] += 1
            if rating == UNREADABLE:
                unreadable.append(_name(path))
    return keep, {"schema": SELECTION_SCHEMA, "minimum_level": level,
                  "excluded_rules_sha256": policy["excluded_rules_sha256"],
                  "query_count": len(paths), "run_count": len(keep), "run_by_rating": counts,
                  "left_out": left_out, "unreadable_metadata": unreadable,
                  **({"threat_models": policy["threat_models"]} if "threat_models" in policy else {})}


def load_selection(path: Path, policy: Mapping[str, Any]) -> dict[str, Any]:
    """The record a query action left, which must show that this policy was applied."""
    if path.is_symlink() or not path.is_file() or path.stat().st_size > SELECTION_BYTES_LIMIT:
        raise ValueError("CodeQL query selection record is missing or invalid")
    value = json.loads(path.read_text(encoding="utf-8"))
    left_out = value.get("left_out") if isinstance(value, dict) else None
    if (not isinstance(left_out, list) or value.get("schema") != SELECTION_SCHEMA
            or value.get("minimum_level") != policy["minimum_level"]
            or value.get("excluded_rules_sha256") != policy["excluded_rules_sha256"]
            or value.get("threat_models") != policy.get("threat_models")
            or type(value.get("run_count")) is not int or value["run_count"] < 0
            or value.get("query_count") != value["run_count"] + len(left_out)
            or not all(isinstance(item, dict) and item.get("reason") in (BELOW_LEVEL, BY_NAME)
                       and isinstance(item.get("rule"), str) and isinstance(item.get("rating"), str)
                       for item in left_out)):
        raise ValueError("CodeQL query selection record does not match the query policy")
    return value


def scope_summary(selection: Mapping[str, Any]) -> dict[str, Any]:
    """One query set's short form; the full record is published once under ``selection_sha256``."""
    return {"minimum_level": selection["minimum_level"], "queries_run": selection["run_count"],
            "rules_left_out": len(selection["left_out"]), "selection_sha256": selection_sha256(selection),
            **({"threat_models": selection["threat_models"]} if "threat_models" in selection else {})}


def selection_sha256(selection: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical(selection)).hexdigest()
