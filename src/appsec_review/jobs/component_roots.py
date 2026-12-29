"""Accepted components and the folder that holds a path. Imports no other repository module, so the review
scope, which configuration loading imports, can share it with the jobs."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any


@dataclass(frozen=True, slots=True)
class Component:
    component_id: str
    root: str
    identity: str


def root_of(value: Any) -> str:
    text = str(value or ".").replace("\\", "/").strip("/")
    return "." if text in {"", "."} else str(PurePosixPath(text))


def under(path: str, root: str) -> bool:
    return root == "." or path == root or path.startswith(root + "/")


def longest_root(path: str | None, items: Iterable[Any], key: Callable[[Any], str]) -> Any | None:
    """The item with the deepest root that holds ``path``; equal roots go by identity."""
    if path is None:
        return None
    matches = [item for item in items if under(path, key(item))]
    if not matches:
        return None
    return sorted(matches, key=lambda item: (-len(key(item)) if key(item) != "." else 0, key(item),
                                             getattr(item, "identity", "")))[0]


def owners_or_folder(path: str | None, components: Iterable[Component],
                     file_owners: Callable[[str], tuple[Component, ...]] | None) -> tuple[Component, ...]:
    """Every component that owns ``path``, primary first; the folder's component when tagging names none."""
    owners = file_owners(path) if file_owners is not None and path is not None else ()
    if owners:
        return owners
    folder = longest_root(path, components, lambda item: item.root)
    return (folder,) if folder is not None else ()


__all__ = ["Component", "longest_root", "owners_or_folder", "root_of", "under"]
