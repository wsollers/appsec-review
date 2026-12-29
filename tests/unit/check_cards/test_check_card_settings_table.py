from __future__ import annotations

import json

from appsec_review.check_cards.__main__ import main
from appsec_review.check_cards.settings_table import settings_table, spread, table_from
from tests.unit.check_cards.cards import COPY, LOG, card, library, place


def test_counted_places_give_a_row_per_choice_of_settings(tmp_path):
    book = library(tmp_path)
    text = table_from(book, {"counts": {LOG: 200, COPY: 2}, "seeds": 1, "reach": {"not_reachable": 1}}, source_tokens=10)
    rows = {cells[0]: cells[1:] for line in text.splitlines()[2:] for cells in [line.strip("| ").split(" | ")]}
    assert list(rows) == ["ask everything", "minimum 3", "minimum 5", "minimum 10", "minimum 20",
                          "share 50%", "share 20%", "share 10%"]
    assert rows["ask everything"][:2] == ["204", "0"]
    assert rows["ask everything"][3] == "2,020" and rows["minimum 3"][:2] == ["200", "4"]  # two items at each copy
    assert all(int(asked) + int(skipped) == 204 for asked, skipped, *_ in rows.values())
    only = table_from(book, {"counts": {LOG: 200, COPY: 2}, "seeds": 1}, source_tokens=10, only=[LOG])
    assert "| ask everything | 200 | 0 |" in only


def test_real_places_are_counted_as_given(tmp_path):
    book = library(tmp_path, card(languages=["any"]))
    rows = settings_table(book, [[place(name) for name in "abc"]], source_tokens=800)
    assert (rows[0]["items"], rows[0]["reread_tokens"], rows[2]["skipped"]) == (6, 2400, 6)


def test_a_few_components_hold_most_places_and_none_is_lost():
    sizes = spread(500, 17)
    assert sum(sizes) == 500 and sizes[0] > 150 and sizes == sorted(sizes, reverse=True)


def test_the_command_prints_the_table_for_a_file(tmp_path, capsys):
    source = tmp_path / "places.json"
    source.write_text(json.dumps({"places": [{"id": "a", "component": "server", "path": "src/a.cpp", "lines": [10, 19],
                                               "facts": [COPY], "language": "cpp", "source_sha256": "x"}]}), encoding="utf-8")
    assert main(["settings", str(source), "--source-tokens", "500"]) == 0
    row = capsys.readouterr().out.splitlines()[2]
    assert row.startswith("| ask everything | ") and "| 500 |" in row
