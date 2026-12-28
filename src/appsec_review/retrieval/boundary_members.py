"""How a trust-boundary record holds its files and components.

A stored list keeps at most ``PRODUCER_LIST_ITEMS`` entries. Membership is a lookup key, so a longer list is
continued in pages: ``source_paths`` holds the first page and ``more_source_paths`` a list of further pages.
Readers ask ``boundary_members``; queries match with ``member_sql``.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from appsec_review.retrieval.model import PRODUCER_LIST_ITEMS

BOUNDARY_SCHEMA = "appsec-review/threat-boundary-index/1"
PAGED_FIELDS = ("source_paths", "evidence_paths", "component_ids")


def member_pages(field: str, values: Sequence[str]) -> dict[str, Any]:
    """The record fields that hold ``values`` whole."""
    if field not in PAGED_FIELDS:
        raise ValueError(f"not a paged boundary field: {field}")
    pages = [list(values[start:start + PRODUCER_LIST_ITEMS])
             for start in range(0, len(values), PRODUCER_LIST_ITEMS)]
    return {field: pages[0] if pages else [], **({f"more_{field}": pages[1:]} if len(pages) > 1 else {})}


def boundary_members(result: Mapping[str, Any], field: str) -> list[str]:
    """Every member that the record holds, in stored order."""
    first, more = result.get(field), result.get(f"more_{field}")
    pages = (first if isinstance(first, (list, tuple)) else (),
             *(page for page in (more if isinstance(more, (list, tuple)) else ()) if isinstance(page, (list, tuple))))
    return [value for page in pages for value in page if isinstance(value, str)]


def member_sql(field: str) -> str:
    """An SQL test, with one parameter, for a member of the record in ``e.payload_json``."""
    if field not in PAGED_FIELDS:
        raise ValueError(f"not a paged boundary field: {field}")
    return (f"? IN (SELECT m.value FROM json_each(e.payload_json, '$.result.{field}') m UNION ALL "
            f"SELECT m.value FROM json_each(e.payload_json, '$.result.more_{field}') p, json_each(p.value) m)")
