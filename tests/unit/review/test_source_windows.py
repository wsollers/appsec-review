"""Every program source line of a hunted unit is in exactly one of its packages (``review.source_windows``)."""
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


def test_a_unit_about_files_shows_every_function_even_when_operations_cover_them_all() -> None:
    """The area's mission is about these functions; its package started without a line of them."""
    files = {"a.c": _source([10, 10, 10])}
    sites = {f"operation-{line}": UnitSource(f"operation-{line}", ("a.c",), {"a.c": (line,)}) for line in (3, 15, 26)}
    found = _assigned(files, [*sites.values(), UnitSource("area", ("a.c",))])
    for (first, last, _name), operation in zip(function_extents(files["a.c"], "a.c"), sites, strict=True):
        [[window]] = found[operation].packages            # the function around the site, and nothing else
        assert (window.start_line, window.end_line) == (first, last)
    [package] = found["area"].packages
    assert {line for window in package for line in range(window.start_line, window.end_line + 1)} \
        >= {number for number, line in enumerate(files["a.c"], 1) if line}


def test_a_file_that_cannot_be_read_is_named_and_a_long_line_says_what_it_leaves_out() -> None:
    found = _assigned({"a.c": _source([4])}, [UnitSource("unit", ("a.c", "gone.c"))])
    assert found["unit"].without_source == ("gone.c",)
    assert clip_line("x" * MAX_LINE_CHARS) == "x" * MAX_LINE_CHARS
    assert clip_line("x" * (MAX_LINE_CHARS + 7)).endswith("[7 more characters of this line not shown]")
