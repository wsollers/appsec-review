"""Component owners of a source file, as security tagging decided them.

Security tagging saves the cataloged components and the project source lists in its scope document and
the target classes of each component in its collation document. Every later job files a lead or a code
area under a component with that one decision, so a file that a generated project lists reaches that
project's tags. The rule lives here because review-data indexing, package assembly and the review
stages all need it and none of them may import a later job.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
import hashlib
import json
from pathlib import Path
from typing import Any

from appsec_review.jobs.cataloging import (
    EARLIER_SOURCE_ECOSYSTEMS, MANIFEST_ECOSYSTEMS, MANIFEST_SUFFIX_ECOSYSTEMS, SOURCE_ECOSYSTEMS,
)
from appsec_review.jobs.component_ownership import Ownership, resolve_ownership
from appsec_review.jobs.component_roots import Component
from appsec_review.jobs.project_sources import SOLUTION_ECOSYSTEM, ProjectListing, settle_ownership
from appsec_review.runtime.artifacts import completed_instances, resolve_artifact_inputs
from appsec_review.storage import canonical_json, file_sha256

SCOPE_DOCUMENT = "scope.json"
COLLATION_DOCUMENT = "collation.json"
SCOPE_SCHEMA = "appsec-review/tag-scope/3"
OWNERSHIP_RULES_VERSION = "appsec-review/component-ownership/3"
PRIMARY_OWNER_RULE = "appsec-review/primary-file-owner/1"
# A shared file is reviewed under its most exposed owner. A component without a known class comes before
# the classes that say it is not exposed.
EXPOSURE_ORDER = ("target:network-service", "target:web-api", "target:mobile", "target:cli", None,
                  "target:library", "target:build-tooling", "target:test-only")


def ownership_rules(ecosystems: Mapping[str, str] = SOURCE_ECOSYSTEMS) -> dict[str, Any]:
    """Versioned identity of the component-ownership rules, including the central ecosystem tables."""
    tables = {"manifest_names": MANIFEST_ECOSYSTEMS, "manifest_suffixes": MANIFEST_SUFFIX_ECOSYSTEMS,
              "source_suffixes": ecosystems}
    return {"version": OWNERSHIP_RULES_VERSION,
            "tables_sha256": hashlib.sha256(canonical_json(tables)).hexdigest()}


def decide_ownership(path: str | None, components: Iterable[Mapping[str, Any]],
                     listing: ProjectListing,
                     ecosystems: Mapping[str, str] = SOURCE_ECOSYSTEMS) -> tuple[Ownership, Ownership]:
    """The folder decision for ``path`` and the decision with the project source lists.

    A component without a project file is only a folder, so it has no claim to a file that a project lists.
    """
    listed = listing.owners.get(path, ()) if path else ()
    components = tuple(item for item in components if not listed or item.get("manifest", "") is not None)
    folder = resolve_ownership(path, components, ecosystems)
    near = [item for item in components if item["component_id"] in folder.candidates]
    projects = [item for item in near if item.get("ecosystem") != SOLUTION_ECOSYSTEM]
    candidates = folder
    if folder.status == "ambiguous" and projects and len(projects) < len(near):
        candidates = resolve_ownership(path, projects, ecosystems)
    return folder, settle_ownership(
        candidates, listed, explicit=listing.explicit,
        solutions=[item["component_id"] for item in near if item not in projects])


@dataclass(frozen=True, slots=True)
class FileOwners:
    """``path`` to its accepted owners: most exposed first, then the folder's component, then by identifier."""

    catalog: tuple[Mapping[str, Any], ...]
    listing: ProjectListing
    components: Mapping[str, Component]
    exposure: Mapping[str, int]
    ecosystems: Mapping[str, str] = field(default_factory=lambda: SOURCE_ECOSYSTEMS)
    _found: dict[str, tuple[Component, ...]] = field(init=False, repr=False, compare=False, default_factory=dict)

    def __call__(self, path: str) -> tuple[Component, ...]:
        found = self._found.get(path)
        if found is None:
            decision = decide_ownership(path, self.catalog, self.listing, self.ecosystems)[1]
            owners = [self.components[item] for item in decision.component_ids]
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
    """``documents`` carries each path with its digest, so a changed document is never answered from the cache."""
    paths = {Path(path).name: Path(path) for path, _ in documents}

    def read(name: str) -> dict[str, Any]:
        value = json.loads(paths[name].read_text(encoding="utf-8")) if name in paths else {}
        return value if isinstance(value, dict) else {}

    saved = read(SCOPE_DOCUMENT)
    if saved.get("schema") != SCOPE_SCHEMA:
        return None
    if saved.get("target_snapshot") != target_snapshot:
        return "the source lists belong to a different target snapshot"
    ecosystems = next((table for table in (SOURCE_ECOSYSTEMS, EARLIER_SOURCE_ECOSYSTEMS)
                       if saved.get("ownership_rules") == ownership_rules(table)), None)
    if ecosystems is None:
        return "the source lists were saved under different component ownership rules"
    by_identity = {item.identity: item for item in components}
    known = {item["component_id"]: by_identity.get(item["logical_id"]) for item in saved["components"]}
    if None in known.values():
        return "the source lists name components that the accepted catalog does not have"
    classes = {item["component_id"]: item["target_classes"] for item in read(COLLATION_DOCUMENT).get("components", ())}
    return FileOwners(tuple(saved["components"]), ProjectListing.from_record(saved["project_sources"]), known,
                      {item.component_id: _exposure(classes.get(key, ())) for key, item in known.items()}, ecosystems)


def owner_documents(documents: Iterable[Path]) -> tuple[tuple[str, str], ...]:
    """The scope and collation documents among ``documents`` with their digests, in path order."""
    return tuple(sorted((str(path), file_sha256(path)) for path in documents
                        if path.name in {SCOPE_DOCUMENT, COLLATION_DOCUMENT}))


def load_file_owners(documents: tuple[tuple[str, str], ...], components: Iterable[Component],
                     target_snapshot: str) -> FileOwners | str | None:
    """The owners, ``None`` when tagging saved no source lists, or why the saved lists cannot be used."""
    return _load(documents, tuple(components), target_snapshot)


def accepted_owner_documents(run_root: Path) -> tuple[tuple[str, str], ...]:
    """The documents of the run's completed security tagging; empty when it has not completed."""
    from appsec_review.jobs.artifacts import TAGGING_DOCUMENTS

    if not completed_instances(run_root, TAGGING_DOCUMENTS.job):
        return ()
    return owner_documents(item.path for item in resolve_artifact_inputs(run_root, TAGGING_DOCUMENTS))


__all__ = ["EXPOSURE_ORDER", "PRIMARY_OWNER_RULE", "FileOwners", "accepted_owner_documents",
           "decide_ownership", "load_file_owners", "owner_documents", "ownership_rules"]
