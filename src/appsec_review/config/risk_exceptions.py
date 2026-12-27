"""The operator's private list of accepted risks: known findings that will not be fixed.

The ``[risk_exceptions]`` table lives only in the host's untracked local-exclusions layer
(``data/local-exclusions.toml``), never in the repository. Each entry names what it covers, who
accepted it and the date it stops applying (docs/operations/risk-exceptions.md). This module is the
strict parser; what an entry matches is decided in one place, ``review/risk_exceptions.py``.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import datetime
import re
from typing import Any

from appsec_review.path_globs import validate_glob_patterns

TABLE = "risk_exceptions"
MAX_ENTRIES = 1000
MAX_VALUES = 256
REQUIRED_FIELDS = ("id", "product", "reason", "approved_by", "recorded_on", "expires_on")
MATCH_FIELDS = ("rules", "scanners", "cwes", "paths", "fingerprints")
ENTRY_FIELDS = (*REQUIRED_FIELDS, *MATCH_FIELDS, "reference")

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


def _values(value: Any, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or len(value) > MAX_VALUES:
        raise ValueError(f"{field} must be a non-empty list of at most {MAX_VALUES} strings")
    items = tuple(_text(item, field, 256) for item in value)
    if len(set(items)) != len(items):
        raise ValueError(f"{field} repeats a value")
    return items


def _catch_all(pattern: str) -> bool:
    return not pattern.replace("*", "").replace("/", "").replace("?", "")


@dataclass(frozen=True, slots=True)
class RiskException:
    """One accepted risk. Every kind of criterion that is given must match; within a kind, any value."""

    id: str
    product: str
    reason: str
    approved_by: str
    recorded_on: str
    expires_on: str
    rules: tuple[str, ...] = ()
    scanners: tuple[str, ...] = ()
    cwes: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    fingerprints: tuple[str, ...] = ()
    reference: str | None = None

    def view(self) -> dict[str, Any]:
        """The entry as it is written in the file, with the criteria it does not use left out."""
        document: dict[str, Any] = {name: getattr(self, name) for name in REQUIRED_FIELDS}
        document.update({name: list(getattr(self, name)) for name in MATCH_FIELDS if getattr(self, name)})
        if self.reference is not None:
            document["reference"] = self.reference
        return document


@dataclass(frozen=True, slots=True)
class RiskExceptions:
    """The validated list, with the evaluation date and product of the run it is applied to.

    ``evaluation_date`` is ``None`` when the list leaves it out: the run's own recorded date applies.
    """

    entries: tuple[RiskException, ...]
    evaluation_date: str | None = None
    product: str | None = None

    def view(self) -> dict[str, Any]:
        return {"entries": [entry.view() for entry in self.entries], "evaluation_date": self.evaluation_date,
                "product": self.product}

    @classmethod
    def from_view(cls, value: Any) -> RiskExceptions:
        """Read back what :meth:`view` wrote."""
        if not isinstance(value, Mapping) or set(value) != {"entries", "evaluation_date", "product"}:
            raise ValueError("risk exceptions record must hold entries, evaluation_date and product")
        table = {"entries": value["entries"]}
        if value["evaluation_date"] is not None:
            table["evaluation_date"] = value["evaluation_date"]
        return parse_risk_exceptions(table, product=value["product"])


def _entry(value: Any, position: int) -> RiskException:
    from .loader import resolve_product_slug

    where = f"{TABLE}.entries[{position}]"
    if not isinstance(value, Mapping):
        raise ValueError(f"{where} must be a table")
    unknown = sorted(str(key) for key in set(value) - set(ENTRY_FIELDS))
    if unknown:
        raise ValueError(f"{where} has unknown keys: {', '.join(unknown)}")
    missing = [name for name in REQUIRED_FIELDS if name not in value]
    if missing:
        raise ValueError(f"{where} is missing: {', '.join(missing)}")
    if not isinstance(value["id"], str) or not _ID.fullmatch(value["id"]):
        raise ValueError(f"{where}.id must match {_ID.pattern}")
    where = f"{TABLE} entry {value['id']}"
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
    recorded = parse_date(value["recorded_on"], f"{where}: recorded_on")
    expires = parse_date(value["expires_on"], f"{where}: expires_on")
    if expires < recorded:
        raise ValueError(f"{where}: expires_on is before recorded_on")
    return RiskException(
        id=value["id"], product=product, reason=_text(value["reason"], f"{where}: reason", 1000),
        approved_by=_text(value["approved_by"], f"{where}: approved_by", 200), recorded_on=recorded,
        expires_on=expires, rules=rules, scanners=scanners, cwes=cwes, paths=paths, fingerprints=fingerprints,
        reference=_text(value["reference"], f"{where}: reference", 500) if "reference" in value else None)


def parse_risk_exceptions(value: Any, *, product: str | None = None) -> RiskExceptions:
    """Validate one ``[risk_exceptions]`` table. Unknown keys and match-everything entries are refused."""
    if not isinstance(value, Mapping):
        raise ValueError(f"[{TABLE}] must be a table")
    unknown = sorted(str(key) for key in set(value) - {"entries", "evaluation_date"})
    if unknown:
        raise ValueError(f"[{TABLE}] has unknown keys: {', '.join(unknown)}")
    rows = value.get("entries")
    if not isinstance(rows, list) or not rows or len(rows) > MAX_ENTRIES:
        raise ValueError(f"[[{TABLE}.entries]] must hold between 1 and {MAX_ENTRIES} entries")
    entries = tuple(sorted((_entry(row, position) for position, row in enumerate(rows)), key=lambda item: item.id))
    repeated = sorted({one.id for one, two in zip(entries, entries[1:]) if one.id == two.id})
    if repeated:
        raise ValueError(f"{TABLE} repeats an entry id: {', '.join(repeated)}")
    date = value.get("evaluation_date")
    return RiskExceptions(entries, None if date is None else parse_date(date, f"{TABLE}.evaluation_date"), product)


__all__ = ["ENTRY_FIELDS", "MATCH_FIELDS", "RiskException", "RiskExceptions", "TABLE", "parse_date",
           "parse_risk_exceptions"]
