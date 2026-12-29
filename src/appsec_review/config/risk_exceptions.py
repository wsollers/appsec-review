"""The operator's private list of known results that are not to be reported.

The ``[risk_exceptions]`` table lives only in the host's untracked local-exclusions layer
(``data/local-exclusions.toml``), never in the repository. Its plain ``rules`` and ``findings`` lists are
enough on their own; ``entries`` can limit a rule to paths and may carry an owner, a reason and an expiry
date (docs/operations/risk-exceptions.md). This module is the strict parser; what an entry matches is
decided in one place, ``review/risk_exceptions.py``.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
import datetime
import hashlib
import re
from typing import Any

from appsec_review.path_globs import validate_glob_patterns

TABLE = "risk_exceptions"
MAX_ENTRIES = 1000
MAX_VALUES = 256
MAX_LABEL = 120
METADATA_FIELDS = ("product", "reason", "approved_by", "recorded_on", "expires_on", "reference")
MATCH_FIELDS = ("rules", "scanners", "cwes", "paths", "fingerprints")
ENTRY_FIELDS = ("id", *METADATA_FIELDS, *MATCH_FIELDS)

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_CWE = re.compile(r"CWE-[1-9][0-9]{0,5}")
_SHA256 = re.compile(r"[0-9a-f]{64}")


def parse_date(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _DATE.fullmatch(value):
        raise ValueError(f'{field} must be a quoted date such as "2026-01-31"')
    try:
        datetime.date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"{field} is not a calendar date: {value}") from exc
    return value


def _text(value: Any, field: str, limit: int) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > limit
            or any(ord(character) < 32 for character in value)):
        raise ValueError(f"{field} must be a non-empty single-line string of at most {limit} characters")
    return value.strip()


def _values(value: Any, field: str, *, limit: int = MAX_VALUES, empty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or not (value or empty) or len(value) > limit:
        raise ValueError(f"{field} must be a {'' if empty else 'non-empty '}list of at most {limit} strings")
    items = tuple(_text(item, field, 256) for item in value)
    if len(set(items)) != len(items):
        raise ValueError(f"{field} repeats a value")
    return items


def _catch_all(pattern: str) -> bool:
    return not pattern.strip("*/?.")


@dataclass(frozen=True, slots=True)
class RiskException:
    """One thing to hide. Every kind of criterion that is given must match; within a kind, any value.

    ``id`` is what the record shows as the reason a result was hidden. An entry written without one is
    labelled by its criteria; only such a label contains a space. An entry without ``expires_on`` never expires.
    """

    id: str
    product: str | None = None
    reason: str | None = None
    approved_by: str | None = None
    recorded_on: str | None = None
    expires_on: str | None = None
    reference: str | None = None
    rules: tuple[str, ...] = ()
    scanners: tuple[str, ...] = ()
    cwes: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    fingerprints: tuple[str, ...] = ()
    findings: tuple[str, ...] = ()               # only from the plain ``findings`` list

    def view(self) -> dict[str, Any]:
        """The entry as it is written in the file, with everything it leaves out left out."""
        document: dict[str, Any] = {} if " " in self.id else {"id": self.id}
        document.update({name: getattr(self, name) for name in METADATA_FIELDS if getattr(self, name) is not None})
        document.update({name: list(getattr(self, name)) for name in (*MATCH_FIELDS, "findings")
                         if getattr(self, name)})
        return document


@dataclass(frozen=True, slots=True)
class RiskExceptions:
    """The validated table, with the product of the run it is applied to.

    ``evaluation_date`` matters only to entries that expire; ``None`` means the run's own recorded date.
    """

    entries: tuple[RiskException, ...] = ()
    rules: tuple[str, ...] = ()
    findings: tuple[str, ...] = ()
    evaluation_date: str | None = None
    product: str | None = None

    @property
    def items(self) -> tuple[RiskException, ...]:
        """Everything the table hides: each plain rule and finding is an item of its own."""
        return (*(RiskException(f"rule {rule}", rules=(rule,)) for rule in self.rules),
                *(RiskException(f"finding {finding}", findings=(finding,)) for finding in self.findings),
                *self.entries)

    @property
    def expires(self) -> bool:
        return any(entry.expires_on is not None for entry in self.entries)

    def review_part(self) -> RiskExceptions | None:
        """What applies before a report exists. Finding ids do not: they are known only once it does."""
        return replace(self, findings=()) if self.rules or self.entries else None

    def view(self) -> dict[str, Any]:
        return {"rules": list(self.rules), "findings": list(self.findings),
                "entries": [entry.view() for entry in self.entries], "evaluation_date": self.evaluation_date,
                "product": self.product}

    @classmethod
    def from_view(cls, value: Any) -> RiskExceptions:
        """Read back what :meth:`view` wrote."""
        if not isinstance(value, Mapping) or set(value) != {"rules", "findings", "entries", "evaluation_date",
                                                            "product"}:
            raise ValueError("risk exceptions record must hold rules, findings, entries, evaluation_date and product")
        return parse_risk_exceptions({name: item for name, item in value.items()
                                      if name != "product" and item is not None}, product=value["product"])


def _label(criteria: Mapping[str, tuple[str, ...]]) -> str:
    text = "entry " + "; ".join(f"{name} {', '.join(items)}" for name, items in criteria.items() if items)
    if len(text) <= MAX_LABEL:
        return text
    return f"{text[:MAX_LABEL - 12]}... {hashlib.sha256(text.encode('utf-8')).hexdigest()[:8]}"


def _entry(value: Any, position: int) -> RiskException:
    from .loader import resolve_product_slug

    where = f"{TABLE}.entries[{position}]"
    if not isinstance(value, Mapping):
        raise ValueError(f"{where} must be a table")
    unknown = sorted(str(key) for key in set(value) - set(ENTRY_FIELDS))
    if unknown:
        raise ValueError(f"{where} has unknown keys: {', '.join(unknown)}")
    if "id" in value:
        if not isinstance(value["id"], str) or not _ID.fullmatch(value["id"]):
            raise ValueError(f"{where}.id must match {_ID.pattern}")
        where = f"{TABLE} entry {value['id']}"
    product = None
    if "product" in value:
        product = resolve_product_slug(value["product"])
        if product is None:
            raise ValueError(f"{where}: product must not be empty")
    rules, scanners, cwes, fingerprints = (
        _values(value[name], f"{where}: {name}") if name in value else ()
        for name in ("rules", "scanners", "cwes", "fingerprints"))
    paths: tuple[str, ...] = ()
    if "paths" in value:
        paths = validate_glob_patterns(value["paths"], f"{where}: paths")
        if not paths:
            raise ValueError(f"{where}: paths must not be empty")
    for item in cwes:
        if not _CWE.fullmatch(item):
            raise ValueError(f"{where}: not a CWE identifier: {item!r} (write CWE-693)")
    for item in fingerprints:
        if not _SHA256.fullmatch(item):
            raise ValueError(f"{where}: a fingerprint is 64 lower-case hexadecimal characters")
    if not rules and not fingerprints and not any(not _catch_all(pattern) for pattern in paths):
        raise ValueError(f"{where} would match far too much: name a rule or a fingerprint, or limit it to paths")
    if any(_catch_all(pattern) for pattern in paths) and len(paths) > 1:
        raise ValueError(f"{where}: a catch-all path makes the other paths meaningless")
    recorded, expires = (parse_date(value[name], f"{where}: {name}") if name in value else None
                         for name in ("recorded_on", "expires_on"))
    if recorded is not None and expires is not None and expires < recorded:
        raise ValueError(f"{where}: expires_on is before recorded_on")
    reason, approved_by, reference = (
        _text(value[name], f"{where}: {name}", limit) if name in value else None
        for name, limit in (("reason", 1000), ("approved_by", 200), ("reference", 500)))
    criteria = {"rules": rules, "scanners": scanners, "cwes": cwes, "paths": paths, "fingerprints": fingerprints}
    return RiskException(
        id=value["id"] if "id" in value else _label(criteria), product=product, reason=reason,
        approved_by=approved_by, recorded_on=recorded, expires_on=expires, reference=reference, **criteria)


def parse_risk_exceptions(value: Any, *, product: str | None = None) -> RiskExceptions:
    """Validate one ``[risk_exceptions]`` table. Unknown keys and match-everything entries are refused."""
    if not isinstance(value, Mapping):
        raise ValueError(f"[{TABLE}] must be a table")
    unknown = sorted(str(key) for key in set(value) - {"rules", "findings", "entries", "evaluation_date"})
    if unknown:
        raise ValueError(f"[{TABLE}] has unknown keys: {', '.join(unknown)}")
    rules, findings = (
        tuple(sorted(_values(value[name], f"{TABLE}.{name}", limit=MAX_ENTRIES, empty=True))) if name in value else ()
        for name in ("rules", "findings"))
    rows = value.get("entries", [])
    if not isinstance(rows, list) or len(rows) > MAX_ENTRIES:
        raise ValueError(f"[[{TABLE}.entries]] must hold at most {MAX_ENTRIES} entries")
    if not (rules or findings or rows):
        raise ValueError(f"[{TABLE}] lists nothing: give it rules, findings or entries, or remove the table")
    entries = tuple(sorted((_entry(row, position) for position, row in enumerate(rows)), key=lambda item: item.id))
    repeated = sorted({one.id for one, two in zip(entries, entries[1:]) if one.id == two.id})
    if repeated:
        raise ValueError(f"{TABLE} repeats an entry: {', '.join(repeated)}")
    date = value.get("evaluation_date")
    return RiskExceptions(entries, rules, findings,
                          None if date is None else parse_date(date, f"{TABLE}.evaluation_date"), product)


__all__ = ["ENTRY_FIELDS", "MATCH_FIELDS", "METADATA_FIELDS", "RiskException", "RiskExceptions", "TABLE",
           "parse_date", "parse_risk_exceptions"]
