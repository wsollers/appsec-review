"""Component owners of a file for the review stages, as security tagging decided them.

Security tagging saves the cataloged components and the project source lists in its scope document and
the target classes of each component in its collation document. The review files a lead or a code area
under a component with the same decision, so a file that a generated project lists reaches that project's
tags. Runs whose tagging attempt saved no source lists keep folder ownership.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from functools import lru_cache
import json
from pathlib import Path
from typing import Any

from appsec_review.jobs.job_security_tagging.producers import Scope as TaggingScope, ownership_rules
from appsec_review.jobs.project_sources import ProjectListing
from appsec_review.review.scope import AcceptedScope, Component, ScopeGap, sorted_gaps
from appsec_review.storage import file_sha256

SCOPE_DOCUMENT = "scope.json"
COLLATION_DOCUMENT = "collation.json"
SCOPE_SCHEMA = "appsec-review/tag-scope/3"
# A shared file is reviewed under its most exposed owner. A component without a known class comes before
# the classes that say it is not exposed.
EXPOSURE_ORDER = ("target:network-service", "target:web-api", "target:mobile", "target:cli", None,
                  "target:library", "target:build-tooling", "target:test-only")


@dataclass(frozen=True, slots=True)
class FileOwners:
    """``path`` to its accepted owners: most exposed first, then the folder's component, then by identifier."""

    tagging: TaggingScope
    components: Mapping[str, Component]
    exposure: Mapping[str, int]
    _found: dict[str, tuple[Component, ...]] = field(init=False, repr=False, compare=False, default_factory=dict)

    def __call__(self, path: str) -> tuple[Component, ...]:
        found = self._found.get(path)
        if found is None:
            owners = [self.components[item] for item in self.tagging.ownership(path).component_ids]
            found = self._found[path] = tuple(sorted(owners, key=lambda item: self._order(path, item)))
        return found

    def _order(self, path: str, component: Component) -> tuple[int, int, str]:
        root = component.root
        depth = 0 if root == "." else -len(root) if path.startswith(root + "/") else 1
        return self.exposure[component.component_id], depth, component.component_id


def _exposure(target_classes: Iterable[str]) -> int:
    ranks = [EXPOSURE_ORDER.index(item) for item in target_classes if item in EXPOSURE_ORDER]
    return min(ranks, default=EXPOSURE_ORDER.index(None))


@lru_cache(maxsize=2)
def _load(documents: tuple[tuple[str, str], ...], components: tuple[Component, ...],
          target_snapshot: str) -> FileOwners | str | None:
    """The owners, ``None`` when tagging saved no source lists, or why the saved lists cannot be used.

    ``documents`` carries each path with its digest, so a changed document is never answered from the cache.
    """
    paths = {Path(path).name: Path(path) for path, _ in documents}

    def read(name: str) -> dict[str, Any]:
        value = json.loads(paths[name].read_text(encoding="utf-8")) if name in paths else {}
        return value if isinstance(value, dict) else {}

    saved = read(SCOPE_DOCUMENT)
    if saved.get("schema") != SCOPE_SCHEMA:
        return None
    if saved.get("target_snapshot") != target_snapshot:
        return "the source lists belong to a different target snapshot"
    if saved.get("ownership_rules") != ownership_rules():
        return "the source lists were saved under different component ownership rules"
    by_identity = {item.identity: item for item in components}
    known = {item["component_id"]: by_identity.get(item["logical_id"]) for item in saved["components"]}
    if None in known.values():
        return "the source lists name components that the accepted catalog does not have"
    classes = {item["component_id"]: item["target_classes"] for item in read(COLLATION_DOCUMENT).get("components", ())}
    tagging = TaggingScope(target_snapshot, saved["project"], tuple(saved["components"]),
                           listing=ProjectListing.from_record(saved["project_sources"]))
    return FileOwners(tagging, known, {item.component_id: _exposure(classes.get(key, ()))
                                       for key, item in known.items()})


def with_file_owners(scope: AcceptedScope, documents: Iterable[Path]) -> AcceptedScope:
    """Let ``scope`` answer component ownership from security tagging's saved documents, when they allow it."""
    named = tuple(sorted((str(path), file_sha256(path)) for path in documents
                         if path.name in {SCOPE_DOCUMENT, COLLATION_DOCUMENT}))
    owners = _load(named, scope.components, scope.target_snapshot)
    if isinstance(owners, str):
        return replace(scope, gaps=sorted_gaps((*scope.gaps, ScopeGap(
            "security_tagging", "project_sources", "stale", f"{owners}; components follow folders only"))))
    return replace(scope, file_owners=owners) if owners is not None else scope


__all__ = ["EXPOSURE_ORDER", "FileOwners", "with_file_owners"]
