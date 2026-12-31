"""The text of source files that the build generated. The target's checkout does not have them."""
from __future__ import annotations

from collections.abc import Iterable
from hashlib import sha256

from appsec_review.jobs.artifacts import LEAN_GENERATED_SOURCES
from appsec_review.lean.determination.inventory import SnapshotInventory
from appsec_review.runtime import JobContext


def generated_sources(context: JobContext, inventory: SnapshotInventory) -> dict[str, bytes]:
    """The generated files of one build profile, by the path that its inventory gives them.

    Raises ``ValueError`` if one was not published with the text the inventory was made from.
    """
    if not inventory.generated_sources:
        return {}
    wanted = {row.path for row in inventory.generated_sources}
    return checked_sources(inventory, (
        (path, row.read_bytes()) for row in context.inputs(LEAN_GENERATED_SOURCES)
        if (path := row.relative_path.partition("/")[2]) in wanted))


def checked_sources(inventory: SnapshotInventory, texts: Iterable[tuple[str, bytes]]) -> dict[str, bytes]:
    """Those of ``texts`` that the inventory was made from. Two build profiles can generate one path differently."""
    wanted = {row.path: row.sha256 for row in inventory.generated_sources}
    found = {path: content for path, content in texts if sha256(content).hexdigest() == wanted.get(path)}
    if missing := sorted(wanted.keys() - found.keys()):
        raise ValueError(f"{len(missing)} generated files of {inventory.inventory_id} are missing or have another text "
                         f"than the inventory was made from, such as {missing[0]}")
    return found
