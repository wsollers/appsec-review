"""Every program source line of the hunted units is in exactly one package (``review.source_windows``)."""
from __future__ import annotations

from collections import Counter

from appsec_review.review.slicing.spans import function_extents
from appsec_review.review.source_windows import (
    MAX_LINE_CHARS, SourceBudget, SourceText, UnitSource, assign, clip_line,
)

BUDGET = SourceBudget(40, 64 * 1024)


def _source(sizes: list[int]) -> list[str]:
    """One C function of each size with a blank line after it."""
    lines: list[str] = []
    for index, size in enumerate(sizes):
        lines += [f"int f{index}(int a) {{", *[f"  a += {number};" for number in range(size - 2)], "}", ""]
    return lines


def _assigned(files: dict[str, list[str]], units: list[UnitSource]):
    texts = {path: SourceText(path, f"id:{path}", lines, function_extents(lines, path), BUDGET)
             for path, lines in files.items()}
    return assign(units, texts.get, BUDGET)


def _shown(found) -> Counter:
    return Counter((window.path, line) for unit in found.values() for package in unit.packages for window in package
                   for line in range(window.start_line, window.end_line + 1))


def test_a_unit_larger_than_a_package_is_split_at_function_boundaries_without_losing_a_line() -> None:
    files = {"a.c": _source([12, 25, 9, 30, 38, 3]), "b.c": _source([5, 5, 100, 5])}
    found = _assigned(files, [UnitSource("unit", ("a.c", "b.c"))])
    packages = found["unit"].packages
    assert len(packages) > 4
    assert all(sum(window.end_line - window.start_line + 1 for window in package) <= BUDGET.lines for package in packages)
    shown = _shown(found)
    assert set(shown.values()) == {1}
    assert {(path, number) for path, lines in files.items() for number, line in enumerate(lines, 1) if line} <= set(shown)
    # Only the 100-line function, longer than a package, is parted.
    for path, lines in files.items():
        for first, last, name in function_extents(lines, path):
            holders = sum(any(window.path == path and window.start_line <= last and first <= window.end_line
                              for window in package) for package in packages)
            assert holders == (1 if last - first < BUDGET.lines else 3), name


def test_an_operations_package_is_filled_and_its_lines_are_not_shown_again_by_the_unit_about_the_file() -> None:
    files = {"a.c": _source([10, 10, 10, 10, 10, 10])}
    operation = UnitSource("operation", ("a.c",), {"a.c": (26,)})
    found = _assigned(files, [operation, UnitSource("file", ("a.c",))])
    [package] = found["operation"].packages
    assert any(window.start_line <= 23 and 32 <= window.end_line for window in package)   # the site's function
    assert sum(window.end_line - window.start_line + 1 for window in package) > 30        # filled up
    shown = _shown(found)
    assert set(shown.values()) == {1} and len([line for line in files["a.c"] if line]) <= len(shown)
    assert found["file"].lines_elsewhere == sum(window.end_line - window.start_line + 1 for window in package)


def test_a_file_that_cannot_be_read_is_named_and_a_long_line_says_what_it_leaves_out() -> None:
    found = _assigned({"a.c": _source([4])}, [UnitSource("unit", ("a.c", "gone.c"))])
    assert found["unit"].without_source == ("gone.c",)
    assert clip_line("x" * MAX_LINE_CHARS) == "x" * MAX_LINE_CHARS
    assert clip_line("x" * (MAX_LINE_CHARS + 7)).endswith("[7 more characters of this line not shown]")
