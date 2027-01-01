"""The check cards in the control assessment: places, readings, questions, claims."""
from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.check_cards.library import load_library
from appsec_review.owasp_workbench import card_places
from appsec_review.threat_model.reference import load_reference

ROOT = Path(__file__).resolve().parents[3]
SHIP = """#include <string.h>
static int session_token_ok(const char *token) {
    return token[0] != 0;
}
void receive(char *out, const char *in, unsigned n) {
    memcpy(out, in, n);
}
int idle(int a) {
    return a + 1;
}
"""


@pytest.fixture(scope="module")
def library():
    return load_library()


@pytest.fixture(scope="module")
def catalog():
    return load_reference(ROOT)


def fact_row(kind, path, lines, *, source, **payload):
    """A record of the tag or the graph index."""
    index = "tags" if kind == "tag_assignment" else "analysis"
    return {"identity": f"{kind}:{path}:{lines}:{sorted(payload.items())}", "kind": kind, "index": index,
            "shard_id": "default", "name": payload.get("tag", ""),
            "payload": payload if kind == "tag_assignment" else {"result": payload},
            "location": {"path": path, "file_sha256": hashlib.sha256(source.encode()).hexdigest(),
                         "start_line": lines[0], "end_line": lines[1]}}


TAGS = ({"name": "tags", "shard_id": "default", "sha256": "4" * 64, "producer": {"job": "job_security_tagging"}},)


def test_a_place_is_a_function_with_the_facts_of_every_index(accepted, library, catalog):
    rows = [fact_row("tag_assignment", "a.cpp", (3, 3), source=SHIP, tag="func:authn:jwt"),
            fact_row("entry_point", "a.cpp", (5, 5), source=SHIP, source_class="remote"),
            fact_row("tag_assignment", "a.cpp", (3, 3), source="other content", tag="func:net:http-client")]
    item = accepted({"a.cpp": SHIP}, languages={"a.cpp": "C++"}, extra_rows=rows, extra_shards=TAGS)
    found = card_places.card_places(item.resolver, library, catalog)
    facts = {place.function: place.location.facts for place in found.places.values()}
    assert set(facts) == {"session_token_ok", "receive"}  # nothing is recorded in idle()
    assert facts["session_token_ok"] == {"tag:func:authn:jwt"}
    assert {"source:remote", "recognizer:c_copy_sink/1", "interaction:network_receive"} <= facts["receive"]
    assert all(place.whole and place.location.language == "cpp" for place in found.places.values())
    assert any("other source" in gap for gap in found.gaps["*"])


def test_a_long_function_and_loose_lines_make_excerpts_that_hold_every_fact(accepted, library, catalog):
    body = "\n".join(f"    memcpy(a, b, {line});" if line in (10, 150, 290) else "    a++;" for line in range(300))
    source = f"void big(char *a, char *b) {{\n{body}\n}}\nint table[] = {{1}};\n"
    rows = [fact_row("tag_assignment", "a.cpp", (303, 303), source=source, tag="func:authn:jwt"),
            fact_row("tag_assignment", "a.cpp", (1, 303), source=source, tag="func:net:http-client")]
    item = accepted({"a.cpp": source}, languages={"a.cpp": "C++"}, extra_rows=rows, extra_shards=TAGS)
    found = card_places.card_places(item.resolver, library, catalog)
    pieces = [place for place in found.places.values() if place.function == "big"]
    assert all(not place.whole and place.location.lines[1] - place.location.lines[0] < 120 for place in pieces)
    assert all(any(first <= line <= last for first, last in (place.location.lines for place in pieces))
               for line in (12, 152, 292))
    assert [place.location.facts for place in found.places.values() if not place.function] == [{"tag:func:authn:jwt"}]
    assert any("whole file" in gap for gap in found.gaps["*"])


def test_places_of_the_first_controls_in_the_order_come_first(accepted, library, catalog):
    rows = [fact_row("tag_assignment", "a.cpp", (3, 3), source=SHIP, tag="func:authn:jwt")]
    item = accepted({"a.cpp": SHIP}, languages={"a.cpp": "C++"}, extra_rows=rows, extra_shards=TAGS)
    found = card_places.card_places(item.resolver, library, catalog)
    assert [place.function for place in sorted(found.places.values(), key=lambda place: place.location.rank)
            ] == ["session_token_ok", "receive"]
