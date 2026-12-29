"""The context of a review unit as a list: own code first, the rest in groups, every entry in it exactly once."""
from __future__ import annotations

from collections import Counter
import random

from appsec_review.retrieval.short_rows import CONTEXT, short_line
from appsec_review.review.context_rows import LINE_NUMBERS_CHARS, UNMAPPED_TAG, list_context

OWN = {"src/net/a.c": ((10, 20), (100, 120)), "src/net/listed.c": ()}


def _entry(number: int, role: str, path: str | None = None, line: int | None = None, **fields) -> dict:
    return {"ref": f"asr:{role}:{number:04d}", "role": role, "kind": role, **({"path": path} if path else {}),
            **({"line": line} if line else {}), **fields}


ENTRIES = [
    _entry(1, "tag", "src/net/a.c", 15, tag="cwe:119"),                      # on a line of the package
    _entry(2, "tag", "src/net/a.c", 90, tag="cwe:119"),                      # 10 lines from one
    _entry(3, "tag", "src/net/a.c", 25, tag="cwe:119"),                      # 5 lines from one
    _entry(4, "history", "src/net/listed.c", 1, end_line=900),               # a file whose lines are not known
    *(_entry(number, "tag", "src/net/a.c", 12, tag="lang:c") for number in (5, 6, 7)),       # one entry three times
    *(_entry(number, "tag", "src/net/b.c", number, tag="cwe:119") for number in range(10, 14)),
    _entry(20, "tag", "src/net/b.c", 3, tag="lang:c"),
    *(_entry(number, "tag", "tools/x/c.c", number * 1000, tag="cwe:119") for number in range(30, 80)),
    *(_entry(number, "dependency", name=f"lib{number}") for number in (90, 91)),
    *(_entry(number, "tag", path, number, tag=UNMAPPED_TAG)
      for number, path in enumerate(("src/net/a.c", "src/net/b.c", "tools/x/c.c"), 100)),
]


def _shuffled() -> list[dict]:
    entries = list(ENTRIES)
    random.Random(7).shuffle(entries)
    return entries


def test_own_code_comes_first_one_line_each_and_the_rest_in_groups_by_tag_and_file() -> None:
    listing = list_context(_shuffled(), OWN)
    lines = [short_line(line, CONTEXT, line.get("label")) for line in listing.lines]
    assert lines == [
        "U1 | tag lang:c | \u00d73 | src/net/a.c:12",
        "tag cwe:119 | src/net/a.c:15",
        "tag cwe:119 | src/net/a.c:25",
        "tag cwe:119 | src/net/a.c:90",
        "history | src/net/listed.c:1-900",
        "U2 | dependency | \u00d72 | no place recorded",
        "U3 | tag cwe:119 | \u00d74 | src/net/b.c:10, 11, 12, 13",
        "tag lang:c | src/net/b.c:3",
        "U4 | tag cwe:119 | \u00d750 | tools/x/c.c:30000-79000 (50 line numbers, shortened)",
        "U5 | tag gap:crosswalk-unmapped | \u00d73 | 3 files",
    ]
    assert listing.lines == list_context(ENTRIES, OWN).lines


def test_every_entry_is_behind_exactly_one_line_and_the_totals_count_them_all() -> None:
    listing = list_context(_shuffled(), OWN)
    behind = [row["ref"] for line in listing.lines for row in (
        listing.rows[line["start"]:line["start"] + line["count"]] if "count" in line else (line,))]
    assert behind == [row["ref"] for row in listing.rows]
    assert Counter(behind) == Counter(entry["ref"] for entry in ENTRIES)
    # A line that shortens its line numbers stands for entries that each have theirs.
    group = next(line for line in listing.lines if "shortened" in line.get("lines", ""))
    assert [row["line"] for row in listing.rows[group["start"]:group["start"] + group["count"]]] \
        == [number * 1000 for number in range(30, 80)]
    assert max(len(line.get("lines", "")) for line in listing.lines) <= LINE_NUMBERS_CHARS
    assert listing.totals == {
        "entries": len(ENTRIES), "lines": 10,
        "where": {"on_the_lines_of_this_package": 5, "elsewhere_in_its_files": 3, "no_place_recorded": 2,
                  "other_files_of_the_component": 57},
        "by_kind": {"tag": 64, "dependency": 2, "history": 1},
        "by_tag": {"cwe:119": 57, "lang:c": 4, UNMAPPED_TAG: 3}}
