from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import pytest

from appsec_review.owasp_workbench import evidence
from appsec_review.review.scope import Component


SQL = "def lookup(cursor):\n    return cursor.execute('SELECT 1')\n"


def select(boundary, settings):
    return evidence.component_evidence(boundary.resolver, "api", boundary.files, settings)


def test_accepted_inputs_wires_complete_selection_and_verifies_scope(accepted, settings, monkeypatch):
    boundary = accepted({"app.py": "# before\n" * 200 + SQL, "other.js": "// unknown\n"})
    verified = []
    boundary.scope.verify = lambda: verified.append(True)
    monkeypatch.setattr(evidence, "accept_manifest", lambda *args, **kwargs: boundary.scope)
    monkeypatch.setattr(evidence, "EvidenceResolver", lambda *args, **kwargs: boundary.resolver)
    result = evidence.accepted_inputs(boundary.resolver.core, settings,
                                     manifest_path=boundary.scope.manifest_path)
    assert verified == [True] and result["input_mode"] == "accepted_indexes"
    [item] = result["evidence"]
    assert item["reference"]["locator"]["lines"] == [201, 202]
    assert result["components"][0]["paths"] == ["app.py", "other.js"]
    assert any("unsupported source" in gap for gap in result["components"][0]["limitations"])
    fingerprint = result["components"][0]["evidence_fingerprint"]
    changed = evidence.accepted_inputs(boundary.resolver.core,
        replace(settings, max_discovery_bytes=settings.max_discovery_bytes - 1),
        manifest_path=boundary.scope.manifest_path)
    assert fingerprint != changed["components"][0]["evidence_fingerprint"]


def test_changed_unsupported_source_identity_invalidates_component_coverage(accepted, settings, monkeypatch):
    boundary = accepted({"app.js": "// unknown\n"})
    monkeypatch.setattr(evidence, "accept_manifest", lambda *args, **kwargs: boundary.scope)
    monkeypatch.setattr(evidence, "EvidenceResolver", lambda *args, **kwargs: boundary.resolver)
    before = evidence.accepted_inputs(boundary.resolver.core, settings, manifest_path=boundary.scope.manifest_path)
    boundary.entities[boundary.files[0].identity]["location"]["file_sha256"] = "f" * 64
    after = evidence.accepted_inputs(boundary.resolver.core, settings, manifest_path=boundary.scope.manifest_path)
    assert before["components"][0]["evidence_fingerprint"] != after["components"][0]["evidence_fingerprint"]
    assert not boundary.reads


def test_index_record_of_other_source_bytes_is_integrity_failure(accepted, settings):
    boundary = accepted({"app.py": SQL}, hints=(("app.py", 1, 2),))
    hint = next(row for row in boundary.rows if row["kind"] == "symbol")
    hint["location"]["file_sha256"] = "f" * 64
    with pytest.raises(ValueError, match="index location disagrees"):
        select(boundary, settings)


@pytest.mark.parametrize("damage", ["ambiguous", "invalid_line", "conflicting_owner"])
def test_unresolved_index_location_is_named_gap_with_original_source_fallback(accepted, settings, damage):
    boundary = accepted({"app.py": SQL}, hints=(("app.py", 1, 2),))
    hint = next(row for row in boundary.rows if row["kind"] == "symbol")
    if damage == "ambiguous":
        hint["location"]["ambiguous"] = True
    elif damage == "invalid_line":
        hint["location"]["start_line"] = 0
    else:
        hint["payload"]["component_id"] = "foreign"
    [item], gaps = select(boundary, settings)
    assert item["source_subject"]["complete"]
    assert any("1 location omitted" in gap or "1 record omitted" in gap for gap in gaps)


def test_index_scan_bound_is_explicit_and_does_not_remove_fallback(accepted, settings):
    boundary = accepted({"app.py": SQL}, hints=tuple(("app.py", 1, 2) for _ in range(12)))
    [item], gaps = select(boundary, replace(settings, max_discovery_files=1))
    assert item["source_subject"]["complete"]
    assert any("index scan cap reached" in gap and "count unknown" in gap for gap in gaps)


def test_source_shared_by_components_at_one_root_is_assessed_under_each(accepted, settings, monkeypatch):
    boundary = accepted({"app.py": SQL}, hints=(("app.py", 1, 2),))
    boundary.scope.components += (Component("other", ".", "other-component"),)
    boundary.scope.build_units = tuple(
        SimpleNamespace(build_unit_id=name, root=".") for name in ("first-solution", "second-solution"))
    monkeypatch.setattr(evidence, "accept_manifest", lambda *args, **kwargs: boundary.scope)
    monkeypatch.setattr(evidence, "EvidenceResolver", lambda *args, **kwargs: boundary.resolver)
    component = boundary.entities["component"]
    boundary.entities["other-component"] = {
        **component, "identity": "other-component",
        "payload": {**component["payload"], "component_id": "other"}}
    result = evidence.accepted_inputs(boundary.resolver.core, settings,
                                      manifest_path=boundary.scope.manifest_path)
    assert [item["component_id"] for item in result["evidence"]] == ["api", "other"]
    assert [item["paths"] for item in result["components"]] == [["app.py"], ["app.py"]]
    assert all(any("1 source file shared with other components" in text for text in item["limitations"])
               for item in result["components"])
    assert not any("ambiguous" in text for text in result["limitations"])


def test_unresolved_source_owner_cannot_create_subject(accepted, settings):
    boundary = accepted({"app.py": SQL})
    boundary.scope.components = (Component("other", ".", "other-component"),)
    values, gaps = select(boundary, settings)
    assert not values and any("unresolved source ownership" in gap for gap in gaps)


@pytest.mark.parametrize("damage", ["missing_location", "different_path", "invalid_span"])
def test_corrupt_source_inventory_fails_closed_even_without_recognized_sites(accepted, settings, damage):
    boundary = accepted({"app.py": "x = 1\n"})
    entity = boundary.entities[boundary.files[0].identity]
    if damage == "missing_location":
        entity["location"] = None
    elif damage == "different_path":
        entity["location"]["path"] = "foreign.py"
    else:
        entity["location"]["end_byte"] = 9999
    with pytest.raises(ValueError, match="source inventory disagrees|outside verified"):
        select(boundary, settings)


def test_extra_accepted_facts_preserve_caps_and_unusable_fact_gaps(accepted, settings):
    boundary = accepted({"app.py": SQL})
    for identity, payload in (("fact-a", {"result": {"binding": "unknown"}}), ("fact-b", {}),
                              ("fact-c", {"result": "not requested"})):
        row = {"identity": identity, "kind": "tool_observation", "index": "analysis",
               "shard_id": "default", "location": None, "payload": {"component_id": "api", **payload}}
        boundary.rows.append(row)
        boundary.entities[identity] = row
    values, gaps = select(boundary, replace(settings, max_evidence_per_component=3))
    assert len(values) == 2 and values[1]["category"] == "static_fact"
    assert any("no meaningful structured locator" in gap for gap in gaps)
    assert any("1 accepted non-subject records omitted" in gap for gap in gaps)


def test_model_conclusion_index_locations_never_prioritize_source(accepted, settings):
    boundary = accepted({"a.py": SQL, "z.py": SQL}, hints=(("z.py", 1, 2),))
    hint = next(row for row in boundary.rows if row["kind"] == "symbol")
    hint["payload"]["producer"] = "model"
    [item], gaps = select(boundary, replace(settings, max_evidence_per_component=1))
    assert item["reference"]["locator"]["path"] == "a.py"
    assert any("1 complete recognized subjects omitted" in gap for gap in gaps)


def test_duplicate_inventory_identity_does_not_consume_budget_twice(accepted, settings):
    boundary = accepted({"app.py": SQL})
    boundary.files.append(boundary.files[0])
    values, gaps = select(boundary, replace(settings, max_discovery_bytes=len(SQL.encode())))
    assert len(values) == 1 and not gaps


def test_original_source_identity_is_retained_when_index_hints_are_graph_context(accepted, settings):
    boundary = accepted({"app.py": SQL}, hints=(("app.py", 1, 2),))
    hint = next(row for row in boundary.rows if row["kind"] == "symbol")
    hint["index"], hint["kind"] = "graph", "tool_observation"
    shard = {"name": "graph", "shard_id": "default", "sha256": "4" * 64,
             "producer": {"job": "job_code_graph_index"}}
    boundary.resolver.shards["graph", "default"] = shard
    values, _ = select(boundary, settings)
    assert values[0]["category"] == "source"
    assert values[0]["reference"]["source_identity"] == boundary.files[0].identity
    assert values[0]["reference"]["publication"]["index"] == "source"


def test_subject_identity_resolves_again_after_cache_population(accepted, settings):
    boundary = accepted({"app.py": SQL})
    [item], _ = select(boundary, settings)
    boundary.data["app.py"] = SQL.replace("SELECT 1", "SELECT 2").encode()
    with pytest.raises(ValueError, match="changed after indexing"):
        boundary.resolver.resolve(deepcopy(item["reference"]), component_id="api")


def test_other_component_and_unlocated_graph_context_do_not_supply_subjects(accepted, settings):
    boundary = accepted({"app.py": SQL})
    boundary.scope.components += (Component("other", "other", "other-component"),)
    boundary.rows.append({"identity": "other-fact", "kind": "tool_observation", "index": "analysis",
                          "shard_id": "default", "location": None, "payload": {"component_id": "other"}})
    shard = {"name": "graph", "shard_id": "default", "sha256": "4" * 64,
             "producer": {"job": "job_code_graph_index"}}
    boundary.resolver.shards["graph", "default"] = shard
    boundary.rows.append({"identity": "graph-fact", "kind": "tool_observation", "index": "graph",
                          "shard_id": "default", "location": None, "payload": {"component_id": "api"}})
    values, gaps = select(boundary, settings)
    assert len(values) == 1 and not gaps
    assert values[0]["reference"]["source_identity"] == boundary.files[0].identity


def test_located_scanner_record_cannot_bypass_source_discovery_budget(accepted, settings):
    boundary = accepted({"app.py": SQL})
    row = deepcopy(boundary.rows[0])
    row.update(identity="scanner", kind="tool_observation", index="analysis")
    boundary.rows.append(row)
    values, gaps = select(boundary, replace(settings, max_discovery_bytes=1))
    assert not values
    assert any("1 located non-subject record omitted" in gap for gap in gaps)
    assert boundary.reads == [("app.py", 1)]


def test_subject_index_is_read_once_and_each_component_keeps_only_its_own_records(accepted, settings, monkeypatch):
    names = ("alpha", "beta", "gamma")
    sources = {f"{name}/app.py": SQL for name in names}
    boundary = accepted(sources, hints=[(f"{name}/app.py", 1, 2) for name in names])
    boundary.scope.components = tuple(Component(name, name, f"{name}-component") for name in names)
    template = next(row for row in boundary.rows if row["kind"] == "symbol")
    for name in names:
        boundary.entities[f"{name}-component"] = {
            "identity": f"{name}-component", "kind": "component", "index": "components",
            "shard_id": "default", "payload": {"root": name, "component_id": name}, "location": None}
    located = deepcopy(next(row for row in boundary.rows if row.get("location")
                            and row["location"]["path"] == "beta/app.py"))
    located.update(identity="beta-observation", kind="tool_observation", index="analysis")
    broken = deepcopy(template)
    broken.update(identity="gamma-broken")
    broken["location"] = {**located["location"], "path": "gamma/app.py", "start_line": 0}
    disputed = deepcopy(template)
    disputed.update(identity="disputed", payload={"component_id": "foreign"})
    fact = {"identity": "alpha-fact", "kind": "tool_observation", "index": "analysis", "shard_id": "default",
            "location": None, "payload": {"component_id": "alpha", "result": {"binding": "unknown"}}}
    boundary.rows.extend((located, broken, disputed, fact))
    boundary.entities["alpha-fact"] = fact

    scans = []
    entities = boundary.scope.store.entities

    def counted(shards, *, kinds=(), limit):
        scans.append((kinds, limit))
        return entities(shards, kinds=kinds, limit=limit)

    boundary.scope.store.entities = counted
    monkeypatch.setattr(evidence, "accept_manifest", lambda *args, **kwargs: boundary.scope)
    monkeypatch.setattr(evidence, "EvidenceResolver", lambda *args, **kwargs: boundary.resolver)
    result = evidence.accepted_inputs(boundary.resolver.core, settings, manifest_path=boundary.scope.manifest_path)

    assert scans.count(((), settings.max_discovery_files * 8 + 1)) == 1
    assert {item["component_id"]: item["paths"] for item in result["components"]} == {
        name: [f"{name}/app.py"] for name in names}
    categories = {name: [item["category"] for item in result["evidence"] if item["component_id"] == name]
                  for name in names}
    assert categories == {"alpha": ["source", "static_fact"], "beta": ["source"], "gamma": ["source"]}
    selected = {name: [gap for gap in result["limitations"] if gap.startswith(f"{name}: ")] for name in names}
    shared = "accepted index record has ambiguous or conflicting ownership; 1 record omitted"
    assert selected == {
        "alpha": [f"alpha: {shared}"],
        "beta": [f"beta: {shared}", "beta: beta/app.py: 1 located non-subject record omitted; "
                 "source evidence is selected through the bounded source inventory"],
        "gamma": [f"gamma: {shared}", "gamma: accepted subject location is unresolved; 1 location omitted"],
    }


SEPARATORS = pytest.mark.parametrize("separator", ["\f", "\v", "\x1c", "\x85", "\u2028"],
                                     ids=["form-feed", "vertical-tab", "file-separator", "next-line", "u2028"])


def catalogued(boundary, end_line):
    """Record the line count the target catalog takes from decoded text."""
    boundary.entities[boundary.files[0].identity]["location"]["end_line"] = end_line


@SEPARATORS
def test_unusual_separator_in_c_source_keeps_compiler_line_numbers(accepted, settings, separator):
    text = "// page one\n// " + separator + " page two\nint copy(char *d, const char *s) {\n  strcpy(d, s);\n  return 0;\n}\n"
    boundary = accepted({"x.h": text}, languages={"x.h": "C++"})
    assert len(text.splitlines()) == 7
    catalogued(boundary, 7)
    [item], gaps = select(boundary, settings)
    assert item["reference"]["locator"]["lines"] == [3, 6]
    assert item["excerpt"].splitlines()[0].endswith("int copy(char *d, const char *s) {")
    assert not any("parse failure" in gap for gap in gaps)


@pytest.mark.parametrize("prefix", ["\f\n", "\f", "    \f"], ids=["own-line", "line-start", "indented"])
def test_form_feed_in_python_source_keeps_interpreter_line_numbers(accepted, settings, prefix):
    text = "x = 1\n" + prefix + SQL
    boundary = accepted({"app.py": text})
    catalogued(boundary, len(text.splitlines()))
    [item], gaps = select(boundary, settings)
    first = 3 if prefix.endswith("\n") else 2
    assert item["reference"]["locator"]["lines"] == [first, first + 1]
    assert not any("parse failure" in gap for gap in gaps)


def test_line_count_beyond_both_ways_of_counting_fails_closed(accepted, settings):
    text = "x = 1\n\f\n" + SQL
    boundary = accepted({"app.py": text})
    catalogued(boundary, len(text.splitlines()) + 1)
    with pytest.raises(ValueError, match="outside verified"):
        select(boundary, settings)
