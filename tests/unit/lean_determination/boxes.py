"""A small made-up library whose boxes hold other boxes, each under a key, and its descriptions."""
from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from typing import Any

from appsec_review.lean.determination.libraries import LibraryDescriptions, LibraryUse, TypeSize


def _question(name: str, parameters: str, meaning: str, **more: object) -> dict[str, Any]:
    rows = [row.split() for row in parameters.split(", ")]
    return {"name": name, "parameters": [{"name": item, "type": kind} for kind, item in rows], "meaning": meaning, **more}


COMPILED = {"make": "void (ptr)", "drop": "void (ptr)", "empty": "i1 (ptr)", "find": "ptr (ptr, i64)", "last": "ptr (ptr)",
            "same": "i1 (ptr, ptr)", "get": "ptr (ptr)", "add": "void (ptr, ptr)"}


def symbols(**compiled: str) -> list[dict[str, str]]:
    return [{"symbol": name, "compiled": kind} for name, kind in compiled.items()]


def _function(name: str, text: str, **more: object) -> dict[str, Any]:
    return {"entry_id": name, "symbols": symbols(**{name: COMPILED.get(name, "void (ptr)")}),
            "statement": f"What {name} does.", "lean_expr": text, "documentation": "box.h", **more}


RAW: dict[str, Any] = {
    "schema": "appsec-review/lean-library-descriptions/1", "library_id": "box-1",
    "documentation": "https://example.org/box", "origin": "model", "headers": [],
    "terms": {
        "name": "box", "version": "1.0", "stand_in": None,
        "types": [{"name": "box", "cxx": "Box", "form": "object", "meaning": "A box holds other boxes, each under a key."},
                  {"name": "place", "cxx": "Box::const_iterator", "form": "value", "meaning": "A position in a box, or its end."}],
        "questions": [
            _question("count", "box b", "How many boxes are in it.", result="number"),
            _question("kind", "box b", "What it is made of.", values=["paper", "wood"]),
            _question("key", "box b, number k", "The place of the box with key k, or a number that is no place.", result="number"),
            _question("place_of", "box b, place p", "The number of the place, which is count(b) for the end.", result="number"),
            _question("item", "box b, number i", "Where the box at place i is stored.", result="pointer")]},
    "functions": [
        _function("make", "returns or throws; makes box(arg1); ensures count(arg1) = 0"),
        _function("drop", "returns; ends box(arg1)"),
        _function("empty", "returns; requires box(arg1); ensures (result → count(arg1) = 0) ∧ (count(arg1) = 0 → result)"),
        _function("find", "returns; requires box(arg1); ensures "
                          "(key(arg1, arg2.toNat) < count(arg1) → place_of(arg1, result) = key(arg1, arg2.toNat)) ∧ "
                          "(count(arg1) ≤ key(arg1, arg2.toNat) → place_of(arg1, result) = count(arg1))"),
        _function("last", "returns; requires box(arg1); ensures place_of(arg1, result) = count(arg1)"),
        _function("same", "for some box o; returns; requires place_of(o, at(arg1)) ≤ count(o) ∧ place_of(o, at(arg2)) ≤ count(o); "
                          "ensures (result → place_of(o, at(arg1)) = place_of(o, at(arg2))) ∧ "
                          "(place_of(o, at(arg1)) = place_of(o, at(arg2)) → result)"),
        _function("get", "for some box o; returns; requires place_of(o, at(arg1)) < count(o); "
                         "ensures result = item(o, place_of(o, at(arg1))) ∧ inside(box(o), box(result))"),
        _function("add", "returns or throws; alters box(arg1); requires box(arg2); "
                         "ensures count(arg1) = old(count(arg1)) + 1; thrown box(arg1)")]}

SIZES = (TypeSize("box", 16, 8), TypeSize("place", 8, 8))


def box(change: Callable[[dict[str, Any]], object] = lambda raw: None,
        sizes: tuple[TypeSize, ...] = SIZES) -> tuple[LibraryDescriptions, LibraryUse]:
    """The library after ``change``, and what a contract that uses it says about it."""
    raw = deepcopy(RAW)
    change(raw)
    library = LibraryDescriptions.from_mapping(raw)
    return library, LibraryUse(library.library_id, library.identity_sha256, sizes, library.terms.pinned)


def described(name: str, text: str, **more: object) -> Callable[[dict[str, Any]], object]:
    """The change that gives function ``name`` another description, or adds it."""
    def change(raw: dict[str, Any]) -> None:
        raw["functions"] = [row for row in raw["functions"] if row["entry_id"] != name] + [_function(name, text, **more)]
    return change
