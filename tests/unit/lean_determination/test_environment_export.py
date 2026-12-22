"""Reading an untrusted export: what is understood, what is refused and what counts as equal."""
from __future__ import annotations

from collections.abc import Callable
import json
from typing import Any

import pytest

from appsec_review.lean.determination.environment_export import (
    MAX_NAME_PARTS,
    ExportError,
    Terms,
    read_export,
    show,
)

from .tiny_environment import STATEMENT, Tiny, world

Rows = list[dict[str, Any]]
ROOTS = ("Uses", "Regular", "Hidden", "Bit", "Quot.mk")


def every_kind() -> Tiny:
    """One of every declaration, level and term the format has."""
    tiny = Tiny()
    u = tiny.term("param", ("u",))
    level = tiny.term("imax", tiny.term("max", u, tiny.term("succ", 0)), 0)
    sort = tiny.term("sort", level)
    bit, zero = tiny.const("Bit"), tiny.const("Bit.zero")
    shared = {"levelParams": (), "isUnsafe": False, "numParams": 0}
    tiny.environment.declare(("inductive", {
        "types": ({**shared, "name": ("Bit",), "type": tiny.prop, "numIndices": 0, "all": (("Bit",),),
                   "ctors": (("Bit", "zero"),), "numNested": 0, "isRec": False, "isReflexive": False},),
        "ctors": ({**shared, "name": ("Bit", "zero"), "type": bit, "induct": ("Bit",), "cidx": 0, "numFields": 0},),
        "recs": ({**shared, "name": ("Bit", "rec"), "type": bit, "all": (("Bit",),), "numIndices": 0, "numMotives": 1,
                  "numMinors": 1, "rules": ({"ctor": ("Bit", "zero"), "nfields": 0, "rhs": zero},), "k": True},),
    }))
    for name in ("Eq", "Nat", "String.ofList", "Char.ofNat"):
        tiny.add("axiom", name, tiny.prop)
    for kind, name in (("type", "Quot"), ("ctor", "Quot.mk"), ("lift", "Quot.lift"), ("ind", "Quot.ind")):
        tiny.add("quot", name, tiny.prop, kind=kind)
    value = tiny.term("natVal", str(2**80))
    for node in (("strVal", "π\n\"\\"), ("const", ("Poly",), (level,)), ("proj", ("Bit",), 0, zero), ("bvar", 0)):
        value = tiny.term("app", value, tiny.term(*node))
    value = tiny.term("letE", bit, zero, tiny.term("lam", bit, value))
    tiny.add("axiom", "Poly", sort, levelParams=(("u",),))
    tiny.add("def", "Uses", tiny.term("forallE", bit, bit), value, hints="opaque")
    tiny.add("def", "Regular", bit, zero, hints=7)
    tiny.add("opaque", "Hidden", bit, tiny.const("_private.M.0.x"))
    tiny.add("thm", "_private.M.0.x", bit, zero)
    return tiny


def rows_of(data: bytes) -> Rows:
    return [json.loads(line) for line in data.splitlines()]


def written(rows: Any) -> bytes:
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


def first(rows: Rows, kind: str) -> dict[str, Any]:
    return next(row for row in rows if kind in row)


def test_reads_back_what_it_writes() -> None:
    tiny = every_kind()
    data = tiny.export(*ROOTS)
    assert {key for row in rows_of(data) for key in row} >= {
        "meta", "str", "succ", "max", "imax", "param", "bvar", "sort", "const", "app", "lam", "forallE", "letE", "proj",
        "natVal", "strVal", "axiom", "def", "opaque", "thm", "quot", "inductive"}
    read = read_export(data, tiny.environment.terms)
    assert read.declarations == tiny.environment.declarations
    assert read.write([("Uses",), ("Regular",), ("Hidden",), ("Bit",), ("Quot", "mk")]) == data


def test_a_number_and_its_digits_are_different_name_parts() -> None:
    tiny = Tiny()
    tiny.add("axiom", "x", tiny.prop, name=("x", 1))
    tiny.add("axiom", "x", tiny.prop, name=("x", "1"))
    data = tiny.environment.write([("x", 1), ("x", "1")])
    assert [body["name"] for _, body in read_export(data, Terms()).declarations] == [("x", 1), ("x", "1")]


def test_equality_ignores_numbering_and_binder_names() -> None:
    other = Tiny()  # The same statement, reached after unrelated terms and names.
    other.add("axiom", "Unrelated", other.term("forallE", other.prop, other.term("sort", other.term("succ", 0))))
    plain, terms = world(), Terms()
    for kind, body in plain.environment.declarations:
        if body["name"] in {("True",), ("Model", "check"), ("Frozen", "V1", "statement")}:
            value = other.term("forallE", other.prop, other.term("bvar", 0)) if body["name"] == ("True",) else (
                other.const("True" if body["name"] == ("Model", "check") else "Model.check"))
            other.add(kind, show(body["name"]), other.prop, value)
    rows = rows_of(other.export("Unrelated", STATEMENT))
    first(rows, "forallE")["forallE"].update(name=1, binderInfo="implicit")
    mine, theirs = (read_export(data, terms) for data in (plain.export(STATEMENT), written(rows)))
    for name in (("True",), ("Model", "check"), ("Frozen", "V1", "statement")):
        assert mine.find(name) == theirs.find(name) is not None


def test_keeps_only_what_the_roots_rest_on() -> None:
    tiny = every_kind()
    kept = {body["name"] for kind, body in read_export(tiny.export("Uses"), Terms()).declarations
            if kind != "inductive"}
    assert kept == {("Uses",), ("Poly",), ("Nat",), ("String", "ofList"), ("Char", "ofNat")}
    kept = {body["name"] for _, body in read_export(tiny.export("Quot.ind"), Terms()).declarations}
    assert kept == {("Eq",), ("Quot",), ("Quot", "mk"), ("Quot", "lift"), ("Quot", "ind")}


def test_a_constant_that_is_only_used_is_an_error() -> None:
    tiny = Tiny()
    tiny.add("def", "A", tiny.prop, tiny.const("Missing"))
    with pytest.raises(ExportError, match="Missing is used but not declared"):
        tiny.export("A")


def _long_name(rows: Rows) -> None:
    start = sum("in" in row for row in rows)
    rows += [{"in": start + at + 1, "str": {"pre": start + at, "str": "a"}} for at in range(MAX_NAME_PARTS + 1)]


def _set(kind: str, /, *path: str | int, **changes: Any) -> Callable[[Rows], object]:
    def change(rows: Rows) -> None:
        at: Any = first(rows, kind)
        for step in path:
            at = at[step]
        at.update(changes)
    return change


REFUSED: dict[str, tuple[Callable[[Rows], object], str]] = {
    "another_version": (_set("meta", "meta", "format", version="9"), "not in format"),
    "block_lists_other_types": (_set("inductive", "inductive", "types", 0, all=[]), "does not list its own types"),
    "constructor_of_other_type": (_set("inductive", "inductive", "ctors", 0, induct=0), "do not match"),
    "constructor_unlisted": (_set("inductive", "inductive", "types", 0, ctors=[]), "do not match"),
    "declared_twice": (lambda rows: rows.append(first(rows, "opaque")), "declared twice"),
    "digits_with_leading_zero": (_set("natVal", natVal="01"), "decimal digits"),
    "extra_field": (_set("opaque", "opaque", note=1), "expected exactly the fields"),
    "flag_as_number": (_set("app", "app", fn=True), "does not precede"),
    "later_term": (_set("app", "app", fn=10**6), "does not precede"),
    "long_name": (_long_name, "too many parts"),
    "missing_field": (lambda rows: first(rows, "opaque")["opaque"].pop("value"), "expected exactly the fields"),
    "negative_number": (_set("app", "app", fn=-1), "does not precede"),
    "no_header": (lambda rows: rows.pop(0), "not in format"),
    "not_a_record": (lambda rows: rows.append([]), "expected a record"),  # type: ignore[arg-type]
    "not_text": (_set("strVal", strVal="\ud800"), "surrogates not allowed"),
    "partial_definition": (_set("def", "def", safety="partial"), "unsafe or partial"),
    "skipped_number": (_set("app", ie=10**6), "not numbered in order"),
    "two_kinds": (_set("app", sort=0), "unknown record"),
    "unknown_record": (lambda rows: rows.append({"note": 1}), "unknown record"),
    "unsafe_axiom": (_set("axiom", "axiom", isUnsafe=True), "unsafe constant"),
    "unsafe_type": (_set("inductive", "inductive", "types", 0, isUnsafe=True), "unsafe constant"),
    "wrong_quotient": (_set("quot", "quot", kind="lift"), "not the quotient constant"),
}


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_refuses(case: str) -> None:
    change, message = REFUSED[case]
    rows = rows_of(every_kind().export(*ROOTS))
    read_export(written(rows), Terms())
    change(rows)
    with pytest.raises(ExportError, match=message):
        read_export(written(rows), Terms())


@pytest.mark.parametrize("case", ["cut_short", "deeply_nested", "empty", "not_json", "not_utf8"])
def test_refuses_what_is_not_json_lines(case: str) -> None:
    data = world().export(STATEMENT)
    broken = {"cut_short": data[:-1], "deeply_nested": data + b"[" * 200_000 + b"\n", "empty": b"",
              "not_json": data + b"accepted\n", "not_utf8": data + b'"\xff"\n'}[case]
    with pytest.raises(ExportError):
        read_export(broken, Terms())


def test_an_odd_name_does_not_print_as_an_ordinary_one() -> None:
    assert show(("Classical", "choice")) == "Classical.choice"
    odd = {show(name) for name in (("Classical.choice",), ("Classical", "choice "), ("Classical", "ch\u043eice"), ())}
    assert len(odd) == 4 and "Classical.choice" not in odd and all(text.isascii() for text in odd)
