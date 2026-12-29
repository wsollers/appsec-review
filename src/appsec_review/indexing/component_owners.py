"""The component owners of a file for products and packages built after security tagging."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from appsec_review.indexing.products_base import AcceptedShards
from appsec_review.indexing.store import ShardSet
from appsec_review.jobs.component_roots import Component, owners_or_folder, root_of
from appsec_review.jobs.file_owners import PRIMARY_OWNER_RULE, accepted_owner_documents, load_file_owners

OWNER_LOOKUP_RULE = "appsec-review/component-owner-lookup/1"
# Owners of a path, primary first, and whether security tagging or only the folder names them.
OwnerLookup = Callable[[str], tuple[tuple[str, ...], str]]


@dataclass(frozen=True, slots=True)
class ComponentOwners:
    """``lookup`` is ``None`` when tagging's decision cannot be used, and ``problem`` then says why.

    ``identity`` belongs in the reuse identity of everything that is filed with ``lookup``.
    """

    lookup: OwnerLookup | None
    identity: dict[str, Any]
    problem: str


def accepted_component_owners(view: AcceptedShards) -> ComponentOwners:
    shards = view.select("components")
    components = tuple(sorted({Component(row.native_id, root_of(row.payload.get("root")), row.identity)
                               for row in view.entities(shards, ("component",))},
                              key=lambda item: (item.component_id, item.identity)))
    documents = accepted_owner_documents(view.run_root)
    owners = load_file_owners(documents, components, view.snapshot)
    identity = {"rule": OWNER_LOOKUP_RULE, "primary_owner_rule": PRIMARY_OWNER_RULE,
                "components": ShardSet.identities(shards), "documents": [sha256 for _, sha256 in documents]}
    if owners is None or isinstance(owners, str):
        return ComponentOwners(None, identity, owners or "security tagging saved no project source lists")

    def lookup(path: str) -> tuple[tuple[str, ...], str]:
        found = owners_or_folder(path, components, owners)
        return tuple(item.component_id for item in found), "security_tagging" if owners(path) else "folder"

    return ComponentOwners(lookup, identity, "")


__all__ = ["ComponentOwners", "OwnerLookup", "accepted_component_owners"]
