"""A call out of the model leaves a part of an object unless its description says that it stays inside."""

from __future__ import annotations

from functools import cache
from pathlib import Path

import pytest

from appsec_review.lean.determination.expressions import FACTS
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.limits import UNDESCRIBED, Described, Limits
from appsec_review.lean.extract.outside_uses import NO_RANGE, RANGES, Range, Uses, read_uses
from appsec_review.lean.extract.translate import Project, Translated

FOLDER = Path(__file__).resolve().parents[3] / "tests/fixtures/lean_extract/limits"
UNIT = "outside.cpp"
SOURCE = (FOLDER / UNIT).read_text("utf-8").splitlines()
#: What a contract would say about the functions in the fixture: the compiled type and the description.
SAID = {
    "fill": ("void (ptr, i64)", "returns; requires writable(arg1, arg2.toNat); changes arg1, arg2.toNat"),
    "put": ("void (ptr)", "returns; changes arg1 + 2, 8"),
    "clear": ("void (ptr, i32)", "returns; requires 0 ≤ arg2.toInt; changes arg1, 4 * arg2.toInt"),
    "behind": ("void (ptr)", "returns; requires plain(ptr(arg1 + 32), 13)"),
    "say": ("void (ptr)", "returns; requires terminated(arg1)"),
    "note": ("void (ptr)", "returns; requires terminated(arg1); ensures unchanged(variable(counter), 8)"),
    "same": ("ptr (ptr)", "returns; changes arg1, 12; ensures result = arg1"),
    "find": ("void (ptr, ptr)", "returns; requires readable(arg1, 12); changes arg2, 8; ensures plain(arg2, 8) ∧ ptr(arg2) = arg1"),
}


def statement(symbol: str, compiled: str) -> str:
    return f"{symbol}, compiled as {compiled}, is not modeled. The rest does not matter here."


def said() -> Described:
    found = {(name, compiled): read_uses(statement(name, compiled), text) for name, (compiled, text) in SAID.items()}
    known = {place: uses for place, uses in found.items() if uses is not None}
    assert len(known) == len(SAID)
    return known


@cache
def compiled() -> tuple[Limits, dict[str, str]]:
    p = Project()
    p.add_unit(UNIT, (FOLDER / UNIT).with_suffix(".ll").read_text("utf-8"))
    m = p.units[UNIT].module
    return Limits(Library(p)), {name: symbol for symbol in m.defines for name in functions("") if name in symbol}


def listed(name: str, described: Described) -> list[int]:
    limits, names = compiled()
    key = UNIT, names[name]
    assert isinstance(limits.library.project.translate(*key), Translated)
    found = [limits.library.project.units[UNIT].module.location(place.dbg) for place in limits.places(key, described=described)]
    return sorted({at[1] for at in found if at is not None})


def functions(prefix: str) -> list[str]:
    return [text.split("(")[0].split()[-1] for text in SOURCE if text.startswith(f"void {prefix}")]


@pytest.mark.parametrize("name", functions("right_"))
def test_a_described_call_that_stays_in_the_part_is_not_listed(name: str) -> None:
    assert listed(name, UNDESCRIBED)
    assert listed(name, said()) == []


@pytest.mark.parametrize("name", functions("wrong_"))
def test_a_call_that_may_reach_the_next_part_stays_listed(name: str) -> None:
    start = next(n for n, text in enumerate(SOURCE, 1) if text.startswith(f"void {name}("))
    marked = [n for n in range(start, SOURCE.index("}", start) + 1) if SOURCE[n - 1].endswith("// unchecked")]
    assert marked and listed(name, said()) == marked


def test_a_call_that_ends_the_program_needs_no_description() -> None:
    assert listed("end_of_the_program", UNDESCRIBED) == []


def test_a_description_for_another_type_is_not_used() -> None:
    (uses,) = [row for place, row in said().items() if place[0] == "fill"]
    assert listed("right_whole_member", {("fill", "void (ptr, i32)"): uses})
    assert not listed("right_whole_member", {("fill", "void (ptr, i64)"): uses})


SEND = "i32 (ptr, ptr, ptr, i32)"


@pytest.mark.parametrize(
    ("compiled", "text", "uses"),
    [
        (SEND, "returns; requires writable(arg1, 64) ∧ plain(arg2, 20 + 2) ∧ plain(arg3, arg4.toInt); changes arg1 + 20, 1",
         Uses((Range(0, 0, 64), Range(1, 0, 22), Range(2, 0, 0, ((3, 1),)), Range(0, 20, 1)))),
        ("void (ptr, i64)", "returns; changes arg1, arg2.toNat; ensures plain(arg1, arg2.toNat)",
         Uses((Range(0, 0, 0, ((1, 1),)),))),
        ("void (ptr, i64)", "returns; changes arg1, 2 * arg2.toNat + 1", Uses((Range(0, 0, 1, ((1, 2),)),), stores=True)),
        ("void (ptr, i64)", "returns; changes arg1 + arg2.toNat, 1", Uses((Range(0),))),
        ("void (ptr, i64)", "returns; changes arg1, arg2.toNat * arg2.toNat", Uses((Range(0),), stores=True)),
        ("void (ptr)", "returns; changes arg1, u64(arg1 + 8)", Uses((Range(0), Range(0, 8, 8)), stores=True)),
        ("void (ptr)", "returns; changes arg1, 16; ensures plain(arg1, 8)", Uses((Range(0, 0, 16),), stores=True)),
        ("void (ptr)", "returns; changes arg1, 7", Uses((Range(0, 0, 7),))),
        ("void (ptr)", "returns; changes ptr(arg1 + 8), 4", Uses((Range(0, 8, 8),), memory=True)),
        ("void (ptr, i32)", "returns; requires u32(arg1) = 7 ∨ arg2.toInt = 0", Uses((Range(0, 0, 4),))),
        ("void (ptr)", "returns; requires arg1 = null ∨ terminated(arg1)", Uses((Range(0),))),
        ("i64 (ptr)", "returns; ensures result.toInt ≥ 0", Uses()),
        ("void (ptr)", "returns; ensures unchanged(variable(counter), 8) ∧ i32(variable(counter) + 8) = 1", Uses()),
        ("void (ptr)", "returns; requires readable(variable(counter), 8); changes variable(counter), 4", Uses()),
        ("void (ptr)", "returns; changes variable(last), 8", Uses(stores=True)),
        ("void (ptr)", "returns; changes variable(last), 8; ensures ptr(variable(last)) = arg1", Uses(stores=True)),
        ("void (ptr)", "returns; changes variables", Uses(stores=True)),
        ("void (ptr)", "returns; changes elsewhere", Uses(stores=True)),
        ("void (ptr, ptr)", "returns; changes arg1, 8; ensures plain(arg1, 8) ∧ ptr(arg1) = arg2",
         Uses((Range(0, 0, 8),), stores=True)),
    ],
    ids=["send", "fill", "twice-and-one", "start-of-the-caller", "product", "size-in-memory", "half-plain", "few-bytes",
         "pointer-in-memory", "either",
         "text", "nothing", "one-variable", "changes-a-number", "changes-a-variable", "stores-in-a-variable",
         "variables", "elsewhere", "stores-a-pointer"],
)  # fmt: skip
def test_what_a_description_says_about_memory(compiled: str, text: str, uses: Uses) -> None:
    found = read_uses(statement("f", compiled), text)
    assert found is not None
    assert (set(found.ranges), found.memory, found.stores) == (set(uses.ranges), uses.memory, uses.stores)


def test_the_arguments_that_a_format_prints_count_in_full() -> None:
    text = f"{statement('f', 'void (ptr, i64, ptr, ptr)')} It takes 3 fixed arguments and then a variable number of others."
    found = read_uses(text, "returns; format arg3; changes arg1, arg2.toNat")
    assert found is not None and {Range(2), Range(3), Range(0, 0, 0, ((1, 1),))} == set(found.ranges)


@pytest.mark.parametrize(
    ("compiled", "text"),
    [("void (ptr)", "returns; requires pretty(arg1)"), ("void (ptr)", "changes arg1, 8"), ("void (float)", "returns"),
     ("void (ptr)", "returns; changes variable(a b), 4")],
    ids=["unknown-word", "no-outcome", "type", "no-name"],
)  # fmt: skip
def test_a_description_that_cannot_be_read_does_not_help(compiled: str, text: str) -> None:
    assert read_uses(statement("f", compiled), text) is None


def test_every_fact_is_known_to_name_memory_or_not() -> None:
    # A new word must be put on one of the two lists. Until then a description with it is no help.
    before = {name for name, fact in FACTS.items() if not fact.after_only}
    assert RANGES.keys() | NO_RANGE == before
    assert not RANGES.keys() & NO_RANGE
