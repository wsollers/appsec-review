"""An access that starts in one element of an array of objects and may run into the next one is listed."""

from __future__ import annotations

from functools import cache

import pytest

from appsec_review.lean.extract.elements import ElementLimits
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.limits import UNDESCRIBED, Described, Limits, Place
from appsec_review.lean.extract.outside_uses import read_uses
from appsec_review.lean.extract.translate import Project, Translated

from .test_limits import FOLDER
from .test_outside_uses import statement

UNIT = "elements.cpp"
SOURCE = (FOLDER / UNIT).read_text("utf-8").splitlines()


@cache
def compiled() -> tuple[Library, dict[str, str]]:
    p = Project()
    p.add_unit(UNIT, (FOLDER / UNIT).with_suffix(".ll").read_text("utf-8"))
    m = p.units[UNIT].module
    return Library(p), {name: symbol for symbol in m.defines for name in functions("") if name in symbol}


def functions(prefix: str) -> list[str]:
    return [text.split("(")[0].split()[-1] for text in SOURCE if text.startswith(f"void {prefix}")]


def places(name: str, own: dict[int, int] | None = None, described: Described = UNDESCRIBED) -> list[Place]:
    library, names = compiled()
    key = UNIT, names[name]
    assert isinstance(library.project.translate(*key), Translated)
    return ElementLimits(library).places(key, own or {}, described)


def line(ref: int | None) -> int:
    assert ref is not None
    found = compiled()[0].project.units[UNIT].module.location(ref)
    assert found is not None
    return found[1]


MARKED = [n for n, text in enumerate(SOURCE, 1) if text.endswith("// unchecked")]


@pytest.mark.parametrize("name", functions("wrong_"))
def test_an_access_that_may_run_into_the_next_element_is_listed(name: str) -> None:
    library, names = compiled()
    start = next(n for n, text in enumerate(SOURCE, 1) if text.startswith(f"void {name}("))
    own = range(start, SOURCE.index("}", start) + 1)
    # The two lists belong together: what the list of limits has already need not be here.
    found = [*places(name), *Limits(library).places((UNIT, names[name]))]
    assert found and {line(p.dbg) for p in found} <= set(MARKED)
    assert [n for n in MARKED if n in own] == sorted({line(p.dbg) for p in found if not p.called_from})
    assert all(line(call) in own for p in found for call in p.called_from)


@pytest.mark.parametrize("name", functions("right_"))
def test_an_access_that_stays_in_its_element_or_means_the_array_is_not_listed(name: str) -> None:
    assert places(name) == []


@pytest.mark.parametrize("name", functions("fine_"))
def test_a_right_access_can_be_listed(name: str) -> None:
    # Listing too much only leaves a finding undecided. This records where that happens.
    assert len(places(name)) == 1


def test_most_of_these_accesses_are_on_no_other_list() -> None:
    library, names = compiled()
    known = {name for name in functions("wrong_") if Limits(library).places((UNIT, names[name]))}
    assert known == {"wrong_rows_of_two_sizes"}


@pytest.mark.parametrize(
    ("text", "count"),
    [("changes arg1, 32; ensures plain(arg1, 32)", 0), ("changes arg1, 33; ensures plain(arg1, 33)", 1),
     ("requires terminated(arg1)", 1), ("changes arg1, 32", 1)],
    ids=["one-element", "one-byte-more", "no-end", "may-store-the-pointer"],
)  # fmt: skip
def test_a_description_says_how_much_an_outside_function_uses(text: str, count: int) -> None:
    uses = read_uses(statement("outside", "void (ptr)"), f"returns; {text}")
    assert uses is not None
    assert len(places("wrong_unknown_call", described={("outside", "void (ptr)"): uses})) == count


def test_a_parameter_that_leads_to_one_object_has_no_next_element() -> None:
    assert places("wrong_number_of_rows") and not places("wrong_number_of_rows", {0: 32})


@pytest.mark.parametrize(("size", "count"), [("i64 128", 0), ("i64 120", 1), ("i64 136", 1)], ids=["array", "less", "more"])
def test_only_the_exact_size_means_the_whole_array(size: str, count: int) -> None:
    text = (FOLDER / UNIT).with_suffix(".ll").read_text("utf-8")
    start = text.index("define dso_local void @_Z18right_whole_member")
    end = text.index("\n}\n", start)
    body = text[start:end]
    assert body.count("i64 128") == 1
    p = Project()
    p.add_unit(UNIT, text[:start] + body.replace("i64 128", size) + text[end:])
    assert len(ElementLimits(Library(p)).places((UNIT, "_Z18right_whole_memberP5Table"))) == count
