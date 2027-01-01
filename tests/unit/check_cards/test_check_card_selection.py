from __future__ import annotations

import json
import random
from collections import Counter
from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.application_paths import application_root
from appsec_review.check_cards.library import CheckCardError, reference
from appsec_review.check_cards.selection import (
    ALL_COMPONENTS, NOT_OUTSIDE_FACTS, OUTSIDE_FACTS, BuiltFile, Finding, Settings, limited, locations_from_tags, select,
)
from tests.unit.check_cards.cards import COPY, LOG, LOG_CARD, card, item, library, place, tool

ALL = Settings(min_places_per_component=1)


def left_out(selection) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for row in selection.due:
        out.setdefault(row.subject, set()).add(row.left_out)
    return out


def test_every_item_of_every_matching_card_is_due_in_one_question(tmp_path):
    book = library(tmp_path)
    chosen = select(book, [place("both", facts=[LOG]), place("log", LOG), place("other", "tag:func:net:dns")],
                    settings=ALL)
    assert chosen.questions == {"both": ("copy.size", "copy.lifetime", "log.personal-data"),
                                "log": ("log.personal-data",)}
    assert chosen.without_card == ("other",)
    assert chosen.library_sha256 == book.sha256


def test_the_weakness_of_a_lead_selects_its_card(tmp_path):
    assert select(library(tmp_path), [place("lead", "cwe:CWE-787")]).asked("lead") == ("copy.size", "copy.lifetime")


def test_input_order_changes_nothing(tmp_path):
    book = library(tmp_path)
    spots = [place(f"p{n}", LOG if n % 3 else COPY, line=n + 1, component=f"c{n % 4}", rank=n % 2,
                   reach="unknown" if n % 5 == 0 else "not_reachable") for n in range(60)]
    findings = [Finding(f"f{n}", "sast", frozenset({"CWE-532"}), f"c{n}") for n in range(2)]
    settings = Settings(sample_above=5, sample_share={"log": 0.3}, max_locations=20)
    first = select(book, spots, settings=settings, findings=findings)
    for seed in range(5):
        random.Random(seed).shuffle(spots)
        random.Random(seed).shuffle(findings)
        assert select(book, spots, settings=settings, findings=findings) == first


def test_a_mistyped_fact_fails_instead_of_hiding_the_place(tmp_path):
    with pytest.raises(CheckCardError, match="unknown facts"):
        select(library(tmp_path), [place("p", "recognizer:copy")])


def test_languages_without_questions_are_named_and_unknown_ones_are_asked(tmp_path):
    chosen = select(library(tmp_path), [place("go", language="go"), place("header", language="c-cpp-header"),
                                        place("odd", language="unknown")], settings=ALL)
    assert left_out(chosen) == {"go": {"language_unsupported"}, "header": {""}, "odd": {""}}


def test_limits_leave_named_items_and_follow_the_rank(tmp_path):
    book = library(tmp_path)
    spots = [place("a", rank=2), place("b", rank=1)]
    assert left_out(select(book, spots, settings=Settings(min_places_per_component=1, max_locations=1))) == {
        "a": {"limit"}, "b": {""}}
    assert left_out(select(book, spots, settings=Settings(min_places_per_component=1, max_items=1))) == {
        "a": {"", "limit"}, "b": {"", "limit"}}


def test_a_tool_item_is_due_once_per_component(tmp_path):
    book = library(tmp_path, card(items=[item(), tool()]), LOG_CARD)
    chosen = select(book, [place("a"), place("b"), place("c", LOG, component="web")], built=[BuiltFile("tool", "x", "elf", "1")])
    assert [row.subject for row in chosen.due if row.owner == "tool"] == ["component:server", "component:tool"]


# How much is asked

def test_a_small_group_without_a_reason_is_left_out_with_its_size_and_setting(tmp_path):
    chosen = select(library(tmp_path), [place("a", LOG), place("b", LOG)], settings=Settings(min_places_per_component=3))
    assert left_out(chosen) == {"a": {"below_minimum_size"}, "b": {"below_minimum_size"}}
    assert chosen.due[0].detail == "2 places in the component, 2 in the target; min_places_per_component=3"
    group, = chosen.groups
    assert (group.decision, group.places, group.places_left_out, group.reasons) == ("below_minimum_size", 2, 2, ())


@pytest.mark.parametrize(("spot", "findings", "reason"), [
    ({}, [Finding("f", "secrets", path="src/a.cpp", lines=(12, 12))], "finding_at_place"),
    ({}, [Finding("f", "sast", frozenset({"CWE-532"}), "server")], "finding_of_this_weakness_in_component"),
    ({"facts": ["cwe:CWE-532"]}, [], "finding_at_place"),
    ({"reach": "outside_input"}, [], "takes_outside_input"),
    ({"reach": "reachable"}, [], "reachable_from_outside"),
    ({"reach": "possibly_reachable"}, [], "possibly_reachable_from_outside"),
    ({"reach": "unknown"}, [], "reachability_unknown"),
], ids=["finding-here", "weakness-in-component", "lead-is-the-place", "input", "reachable",
        "possibly", "unknown"])
def test_a_reason_keeps_a_place_of_a_small_group(tmp_path, spot, findings, reason):
    chosen = select(library(tmp_path), [place("a", LOG, **spot), place("b", LOG)], findings=findings)
    everywhere = reason == "finding_of_this_weakness_in_component"  # it concerns every place there
    assert left_out(chosen) == {"a": {""}, "b": {"" if everywhere else "below_minimum_size"}}
    assert (chosen.groups[0].decision, chosen.groups[0].reasons) == ("asked_for_a_reason", (reason,))


def test_findings_elsewhere_or_of_another_weakness_are_no_reason(tmp_path):
    findings = [Finding("line", "sast", path="src/a.cpp", lines=(99, 99)),
                Finding("component", "sast", frozenset({"CWE-532"}), "web"),
                Finding("weakness", "sast", frozenset({"CWE-89"}), "server")]
    assert left_out(select(library(tmp_path), [place("a", LOG)], findings=findings)) == {"a": {"below_minimum_size"}}


def test_a_high_impact_card_is_asked_at_any_size(tmp_path):
    book = library(tmp_path, card(always_ask={"area": "memory safety on received data", "reason": "One is enough."}))
    chosen = select(book, [place("a")], settings=Settings(min_places=100, min_places_per_component=100))
    assert left_out(chosen) == {"a": {""}}
    assert chosen.groups[0].reasons == ("always_ask",)


def test_the_size_is_distinct_places_and_is_judged_per_component_and_target(tmp_path):
    book = library(tmp_path)
    twice = [place("a", LOG), place("a2", LOG)]
    twice[1] = type(twice[1])(**{**{name: getattr(twice[1], name) for name in twice[1].__slots__}, "path": twice[0].path})
    assert select(book, twice, settings=Settings(min_places_per_component=2)).groups[0].places == 1
    spread = [place(f"p{n}", LOG, component=f"c{n}") for n in range(3)]
    assert set().union(*left_out(select(book, spread, settings=Settings(2, 1))).values()) == {""}
    assert set().union(*left_out(select(book, spread, settings=Settings(4, 1))).values()) == {"below_minimum_size"}


@pytest.mark.parametrize("component", ["server", ALL_COMPONENTS])
def test_an_incomplete_count_is_stated(tmp_path, component):
    chosen = select(library(tmp_path), [place("a", LOG)], count_gaps={component: ["3 files were not parsed"]})
    assert not chosen.groups[0].count_complete
    assert chosen.due[0].detail.endswith("the count is incomplete: 3 files were not parsed")


def test_a_sample_is_stable_and_keeps_places_with_a_reason(tmp_path):
    book = library(tmp_path)
    spots = [place(f"p{n:03}", LOG, reach="outside_input" if n < 7 else "not_reachable") for n in range(107)]
    findings = [Finding("f", "sast", path="src/p050.cpp", lines=(10, 11))]
    settings = Settings(sample_above=50, sample_share={"log": 0.1})
    chosen = select(book, spots, settings=settings, findings=findings)
    asked = set(chosen.questions)
    assert {f"p{n:03}" for n in range(7)} | {"p050"} <= asked
    assert 8 + 3 <= len(asked) <= 8 + 18  # about a tenth of the 99 places without a reason
    assert chosen.groups[0].places_left_out == 107 - len(asked)
    assert {row.left_out for row in chosen.due if row.subject not in asked} == {"not_in_sample"}
    assert set(select(book, spots[::-1], settings=settings, findings=findings).questions) == asked


def sample(book, spots, findings=(), **changes):
    return select(book, spots, findings=findings, settings=Settings(sample_above=50, sample_share={"log": 0.1}, **changes))


@pytest.mark.parametrize(("spot", "findings"), [
    ({"reach": "outside_input"}, []), ({"reach": "reachable"}, []), ({"reach": "possibly_reachable"}, []),
    ({"facts": ["cwe:CWE-532"]}, []), ({}, [Finding("f", "sast", path="src/kept.cpp", lines=(10, 11))]),
], ids=["input", "reachable", "possibly", "lead", "finding"])
def test_in_a_large_group_a_reason_keeps_its_own_place_only(tmp_path, spot, findings):
    spots = [place(f"p{n:03}", LOG) for n in range(100)]
    chosen = sample(library(tmp_path), [*spots, place("kept", LOG, **spot)], findings)
    assert set(chosen.questions) == {"kept", *sample(library(tmp_path), spots).questions}


def test_a_finding_elsewhere_in_the_component_keeps_no_place_of_a_large_group(tmp_path):
    finding = Finding("f", "sast", frozenset({"CWE-532"}), "server")
    book, spots = library(tmp_path), [place(f"p{n:03}", LOG) for n in range(100)]
    assert sample(book, spots, [finding]).questions == sample(book, spots).questions


def test_unknown_reachability_is_sampled_and_counted_apart_unless_the_setting_keeps_it(tmp_path):
    book = library(tmp_path)
    spots = [place(f"p{n:03}", LOG, reach="unknown" if n < 40 else "not_reachable") for n in range(100)]
    chosen = sample(book, spots)
    dropped = {f"p{n:03}" for n in range(40)} - set(chosen.questions)
    assert 0 < len(chosen.questions) < 25 and dropped
    assert {row.subject for row in chosen.due if row.reach_unknown} == dropped
    assert {row.subject for row in chosen.due if row.detail.endswith("; reachability unknown")} == dropped
    assert chosen.groups[0].places_left_out_reach_unknown == len(dropped)
    kept = sample(book, spots, sample_keeps_unknown=True)
    assert set(kept.questions) == {f"p{n:03}" for n in range(40)} | set(chosen.questions) and kept.groups[0].places_left_out_reach_unknown == 0


def test_a_high_impact_card_is_sampled_only_when_a_setting_says_so(tmp_path):
    book = library(tmp_path, card("log", cwes=["CWE-532"], applies_to=[LOG],
                                  always_ask={"area": "secrets", "reason": "One is enough."}))
    spots = [place(f"p{n:03}", LOG) for n in range(100)]
    whole = sample(book, spots)
    assert len(whole.questions) == 100 and whole.groups[0].decision == "asked_for_a_reason"
    assert whole.groups[0].setting.endswith("sample_always_ask=false")
    assert len(sample(book, spots, sample_always_ask=True).questions) < 25


def test_an_entry_point_is_never_sampled_out_whatever_the_reachability_says(tmp_path):
    assert OUTSIDE_FACTS <= reference().facts
    book, spots = library(tmp_path), [place(f"p{n:03}", LOG) for n in range(100)]
    facts = [*sorted(OUTSIDE_FACTS), "tag:surface:entry:rpc"]
    entries = [place(f"entry{n}", LOG, facts=[fact], reach="unknown" if n % 2 else "not_reachable")
               for n, fact in enumerate(facts)]
    assert {entry.id for entry in entries} <= set(sample(book, [*spots, *entries]).questions)


def test_new_places_and_moved_lines_do_not_change_the_rest_of_a_sample(tmp_path):
    book, spots = library(tmp_path), [place(f"p{n:03}", LOG) for n in range(100)]
    before = set(sample(book, spots).questions)
    assert set(sample(book, [*spots, *(place(f"new{n}", LOG) for n in range(60))]).questions) >= before
    moved = [replace(entry, lines=(entry.lines[0] + 200, entry.lines[1] + 200)) for entry in spots]
    assert set(sample(book, moved).questions) == before


def test_a_sample_keeps_at_least_one_place(tmp_path):
    chosen = select(library(tmp_path), [place(f"p{n}", LOG) for n in range(60)],
                    settings=Settings(sample_share={"log": 1e-9}))
    assert len(chosen.questions) == 1


def test_places_in_another_language_count_neither_for_the_size_nor_in_the_sample(tmp_path):
    book = library(tmp_path)
    chosen = select(book, [place("a"), *(place(f"go{n}", language="go", reach="reachable") for n in range(9))])
    assert left_out(chosen) == {"a": {"below_minimum_size"}, **{f"go{n}": {"language_unsupported"} for n in range(9)}}
    group, = chosen.groups
    assert (group.places, group.places_in_target, group.places_language_unsupported) == (1, 1, 9)
    only, = select(book, [place("go", language="go")]).groups
    assert (only.decision, only.places, only.places_language_unsupported) == ("language_unsupported", 0, 1)


@pytest.mark.parametrize(("path", "lines", "hit"), [
    (".\\src\\A.cpp", (12, 12), True), ("./src/x/../a.cpp", (12, 12), True), ("src/a.cpp", (0, 0), True),
    ("src\\a.cpp", (99, 99), False), ("src/b.cpp", (0, 0), False), ("", (0, 0), False),
], ids=["windows", "dots", "no-lines", "other-lines", "other-file", "no-path"])
def test_a_finding_is_matched_by_file_however_its_path_is_written(tmp_path, path, lines, hit):
    chosen = select(library(tmp_path), [place("a", LOG)], findings=[Finding("f", "sast", path=path, lines=lines)])
    assert left_out(chosen) == {"a": {"" if hit else "below_minimum_size"}}


def test_a_limit_takes_verified_findings_then_reasons_then_always_ask_then_the_rest(tmp_path):
    book = library(tmp_path, card(always_ask={"area": "memory safety on received data", "reason": "One is enough."}), LOG_CARD)
    spots = [place("none", LOG), place("unknown", LOG, reach="unknown", rank=1), place("always", rank=2),
             place("lead", LOG, rank=3), place("reachable", LOG, reach="reachable", rank=4), place("verified", LOG, rank=5)]
    findings = [Finding("1", "sast", path="src/lead.cpp"), Finding("2", "sast", path="src/verified.cpp", verified=True)]
    order = ["verified", "lead", "reachable", "always", "unknown", "none"]
    for limit in range(1, 7):
        chosen = select(book, spots, findings=findings,
                        settings=Settings(min_places_per_component=1, max_locations=limit))
        assert set(chosen.questions) == set(order[:limit])


def kept_by(book, spots, most, *, seed=0, **rest):
    spots = list(spots)
    random.Random(seed).shuffle(spots)
    chosen = limited(book, select(book, spots, settings=ALL), most, **rest)
    assert all(row.left_out in ("", "limit") for row in chosen.due)
    assert {row.subject for row in chosen.due if not row.left_out}.isdisjoint(
        row.subject for row in chosen.due if row.left_out)
    return set(chosen.questions)


def test_a_limit_gives_every_open_control_a_few_places_before_any_gets_more(tmp_path):
    """The large component has many places that outside input reaches; the small ones have few or none."""
    book = library(tmp_path)
    large = [place(f"copy{n}", component="a", reach="outside_input") for n in range(40)]
    small = [place("log-b", LOG, component="b"), *(place(f"copy-c{n}", component="c", reach="unknown") for n in range(9))]
    open_controls = {("a", "V1.4.1"), ("a", "V1.4.3"), ("b", "V16.2.5"), ("c", "V1.4.1")}
    for seed in range(4):
        kept = kept_by(book, [*large, *small], 7, seed=seed, open_controls=open_controls)
        assert len(kept & {spot.id for spot in large}) == 3
        assert "log-b" in kept and len([name for name in kept if name.startswith("copy-c")]) == 3
        assert kept == kept_by(book, [*large, *small], 7, seed=seed + 10, open_controls=open_controls)
    more = kept_by(book, [*large, *small], 20, open_controls=open_controls)
    assert len(more & {spot.id for spot in large}) == 16, "after the minimum, places with a reason come first"


def test_outside_input_comes_first_and_answered_controls_come_last(tmp_path):
    book = library(tmp_path)
    spots = [place("quiet"), place("input", reach="outside_input", rank=5),
             *(place(f"log{n}", LOG, reach="outside_input") for n in range(3))]
    rest = {"open_controls": {("server", "V1.4.1")}, "places_per_control": 1}
    assert kept_by(book, spots, 1, **rest) == {"input"}
    assert kept_by(book, spots, 2, **rest) == {"input", "quiet"}, "V16.2.5 has an answer already"
    assert len(kept_by(book, spots, 3, **rest)) == 3


@pytest.mark.parametrize("still_open", [True, False])
@pytest.mark.parametrize("exposed", [True, False])
def test_components_share_by_size_and_shared_source_counts_for_each_owner(tmp_path, still_open, exposed):
    """The program a owns 60 places and two others own 54 of them too. The tool z owns 20, and s only one."""
    sizes = {"a": 60, "z": 20, "s": 1}
    spots = [place(f"{name}:{n}", component=name, reach="outside_input" if exposed and n < 20 else "not_reachable")
             for name, size in sizes.items() for n in range(size)]
    spots += [replace(spot, id=f"{name}:{spot.id}", component=name) for name in "bc" for spot in spots[:54]]
    wanted = {(name, "V1.4.1") for name in "abczs"}
    kept = kept_by(library(tmp_path), spots, 16, open_controls=wanted if still_open else (), places_per_control=1)
    given = Counter(name.split(":")[0] for name in kept)
    assert given["a"] + given["z"] + given["s"] == 16, "shared source takes the limit once"
    expected = {"a": 8, "z": 8} if exposed else {"a": 12, "z": 4}  # with a reason, 20 of each; without, all of them
    assert given["b"] == given["c"] >= given["a"] - 2, "one reading is credited to every owner"
    assert given["s"] or not still_open, "a small component keeps its minimum"
    assert all(abs(given[name] - count) <= 1 for name, count in expected.items()), given


def test_a_limit_counts_source_of_several_components_once_and_settled_places_not_at_all(tmp_path):
    book = library(tmp_path)
    spots = [replace(place("same", component=name), id=f"{name}:same") for name in "ab"]
    spots += [place("other", rank=1), place("settled")]
    assert kept_by(book, spots[:3], 1) == {"a:same", "b:same"}
    chosen = limited(book, select(book, spots, settings=ALL), 1, answered={"settled": {"copy.size", "copy.lifetime"}})
    assert set(chosen.questions) == {"a:same", "b:same", "settled"}, "an answer that exists is kept"


def test_a_finding_of_an_unknown_component_counts_only_for_the_owners_of_its_file(tmp_path):
    spots = [place("a", LOG), place("w", LOG, component="web"), place("c")]
    weakness = frozenset({"CWE-532"})
    beside = Finding("beside", "review_club", weakness, path="src\\c.cpp", lines=(90, 90))
    lost = [Finding("z", "review_club", weakness), Finding("y", "review_club", weakness, path="src/other.cpp")]
    chosen = select(library(tmp_path), spots, findings=[*lost, beside])
    assert left_out(chosen)["a"] == {""} and left_out(chosen)["w"] == {"below_minimum_size"}
    assert chosen.unmatched_findings == ("y", "z")
    assert left_out(select(library(tmp_path / "2"), spots, findings=lost))["a"] == {"below_minimum_size"}


def test_every_fact_that_marks_received_input_counts_as_outside_input():
    def data(name):
        path = Path("data/reference") / name
        return json.loads((application_root(path) / path).read_text(encoding="utf-8"))

    terms = [f"tag:{term}" for term in data("taxonomy/vocabulary.json")["namespaces"]["func"]["terms"]
             if term.startswith("func:net:")]
    assert len(terms) > 10
    assert [term for term in terms if (term in OUTSIDE_FACTS) == (term in NOT_OUTSIDE_FACTS)] == []
    assert set(NOT_OUTSIDE_FACTS) <= set(terms) and all(NOT_OUTSIDE_FACTS.values())
    received = {f"interaction:{name}" for name, row in data("threat-model/interaction-catalog.json")["boundary_for"].items()
                if row and row["boundary_kind"] == "network" and row["direction"] == "inbound"}
    assert received and received <= OUTSIDE_FACTS


def test_sampling_is_off_by_default_and_ignores_smaller_groups(tmp_path):
    book = library(tmp_path)
    spots = [place(f"p{n}", LOG) for n in range(60)]
    assert len(select(book, spots).questions) == 60
    assert len(select(book, spots, settings=Settings(sample_above=60, sample_share={"log": 0.1})).questions) == 60


@pytest.mark.parametrize("changes", [{"min_places": 0}, {"sample_share": {"log": 0}}, {"sample_share": {"log": 1.5}},
                                     {"max_locations": -1}, {"max_cited_share": 1}, {"review_level": 4}, {"sample_keeps_unknown": "no"},
                                     {"reviewers_without_cards": ()}, {"reviewers_without_cards": ("another",)}],
                         ids=["minimum", "zero-share", "large-share", "limit", "cited-share", "level", "switch", "no-free-reader", "other-reader"])
def test_settings_are_checked(changes):
    with pytest.raises(CheckCardError):
        Settings(**changes)


def test_places_come_from_tag_spans_and_not_from_component_tags(tmp_path):
    def tag(name, line=None, **subject):
        location = {"path": "src/a.cpp", "start_line": line, "end_line": line} if line else None
        return {"tag": name, "subject": subject, "evidence": [{"location": location}] if location else [{}]}

    rows = [tag("func:telemetry:app-log", 4, component_id="web"), tag("func:telemetry:app-log", 4, component_id="web"),
            tag("func:telemetry:audit-log", 4, component_id="web"), tag("func:telemetry:app-log", component_id="web"),
            tag("func:net:dns", 9, component_ownership="shared", component_candidates=["web", "tool"]),
            tag("role:logging", 12, component_id="web"), tag("func:net:dns", 20)]
    book = library(tmp_path)
    found = locations_from_tags(rows, book, {"src/a.cpp": "abc"})
    assert {entry.source_sha256 for entry in found} == {"abc"}
    with pytest.raises(CheckCardError, match="no source hash"):
        locations_from_tags(rows, book, {})
    assert [(entry.component, entry.lines[0], entry.language) for entry in found] == [
        ("tool", 9, "cpp"), ("unowned", 20, "cpp"), ("web", 4, "cpp"), ("web", 9, "cpp")]
    assert found[2].facts == {"tag:func:telemetry:app-log", "tag:func:telemetry:audit-log"}


def tagged(names, evidence=lambda name: {"graph_result": {"enclosing_function": {"display": name}}}, step=10):
    return [{"tag": "func:telemetry:app-log", "subject": {"component_id": "web"}, "evidence": [
        {"location": {"path": "src/a.cpp", "start_line": number * step + 3, "end_line": number * step + 3}, **evidence(name)}]}
        for number, name in enumerate(names)]


def sampled(book, rows, **rest):
    spots = locations_from_tags(rows, book, {"src/a.cpp": "abc"}, **rest)
    assert len({entry.id for entry in spots}) == len(rows)
    chosen = select(book, spots, settings=Settings(sample_share={"log": 0.1}))
    return [entry for entry in chosen.locations if entry.id in chosen.questions]


@pytest.mark.parametrize("known_from", ["graph", "operator", "function-list"])
def test_adding_a_place_earlier_in_a_file_keeps_the_sampled_places(tmp_path, known_from):
    book = library(tmp_path, {**LOG_CARD, "applies_to": ["tag:func:telemetry:app-log"]})

    def run(names):
        if known_from == "function-list":
            spans = [("Whole", (1, 9000)), *((name, (n * 10 + 1, n * 10 + 9)) for n, name in enumerate(names))]
            return {entry.anchor for entry in sampled(book, tagged(names, lambda name: {}), functions={"src/a.cpp": spans})}
        evidence = {"operator": lambda name: {"function": name}}.get(known_from)
        return {entry.anchor for entry in sampled(book, tagged(names, *([evidence] if evidence else [])))}

    names = [f"Server::handle{number}" for number in range(300)]
    before = run(names)
    assert 10 <= len(before) <= 60 and before <= set(names)
    assert run(["Server::added", *names]) - {"Server::added"} == before


def test_places_with_the_same_anchor_are_sampled_one_by_one(tmp_path):
    book = library(tmp_path, {**LOG_CARD, "applies_to": ["tag:func:telemetry:app-log"]})
    lines = {entry.lines for entry in sampled(book, tagged(["Server::run"] * 300))}
    assert 10 <= len(lines) <= 60
    assert {entry.lines for entry in sampled(book, tagged(["Server::run"] * 301))} >= lines
