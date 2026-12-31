from __future__ import annotations

from dataclasses import asdict, replace
import tracemalloc

import pytest

from appsec_review.graph import contract as c
from appsec_review.graph.crosscheck import (
    METHOD_AST_NAME, METHOD_CLANGD_SPAN, METHOD_IR_NAME, METHOD_TREE_SITTER_NAME, METHOD_TREE_SITTER_SPAN,
    CrossCheckInputs, SecondaryShard, SharedSyntaxCalls, SourceFile, cross_check, link_symbols, read_secondary,
)
from appsec_review.indexing.store import ShardSet
from appsec_review.retrieval import EntityKind, EntityRecord, IndexBuilder, LogicalIdentity
from appsec_review.retrieval.model import RelationKind
from tests.fixtures.graph.secondary.builder import SCOPE, SNAPSHOT, build_secondary


def _facts(fixture):
    return {
        "agree": fixture.call("helper", "process", "helper(n)"),
        "disagree": fixture.call("other", "process", "other(a)"),
        "external": fixture.call("memcpy", "process", "memcpy(dst, src, b)", dispatch="external_undefined",
                                 callee_symbol=None),
    }


def _run(fixture, facts, **inputs):
    return cross_check(list(facts.values()), CrossCheckInputs(**inputs), target_snapshot=SNAPSHOT, scope=SCOPE,
                       sources=fixture.sources)


def _by_identity(result):
    return {fact.identity.value: fact for fact in result.facts}


def _producer(fact, name):
    return next(item for item in fact.payload["cross_check"]["producers"] if item["name"] == name)


def test_clangd_agreement_in_the_exact_call_span_is_agree_and_eligible(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    facts = _facts(fixture)
    result = _run(fixture, facts, clangd=(fixture.read("clangd"),))
    fact = _by_identity(result)[facts["agree"].identity.value]
    assert fact.payload["cross_check"]["state"] == "agree"
    assert _producer(fact, "clangd") == {"name": "clangd", "state": "agree", "method": METHOD_CLANGD_SPAN}
    assert fact.payload["admissibility"]["direct_eligible"] is True
    assert any(item["shard_id"] == "clangd-native" for item in fact.payload["upstream"])
    derived = [r for r in result.relations if r.kind is RelationKind.DERIVED_FROM and r.source_id == fact.identity.value]
    assert [(r.target_id, r.exact) for r in derived] == [(fixture.ids["clangd:helper"], True)]
    fact.to_entity()  # the updated payload still satisfies the shared contract


def test_clangd_different_callee_at_the_same_span_is_disagree_with_contradiction(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    facts = _facts(fixture)
    result = _run(fixture, facts, clangd=(fixture.read("clangd"),))
    fact = _by_identity(result)[facts["disagree"].identity.value]
    assert fact.payload["cross_check"]["state"] == "disagree"
    assert fact.payload["admissibility"]["direct_eligible"] is False
    assert "cross_check_disagree" in fact.payload["admissibility"]["ineligibility_reasons"]
    contradictions = [r for r in result.relations if r.kind is RelationKind.CONTRADICTS]
    assert len(contradictions) == 1
    relation = contradictions[0]
    assert (relation.source_id, relation.target_id) == (fact.identity.value, fixture.ids["clangd:helper"])
    assert relation.exact is False and "src/net.c:6:13" in relation.ambiguity and "other" in relation.ambiguity
    fact.to_entity()


def test_clangd_edge_without_codeql_counterpart_is_an_ineligible_secondary_only_fact(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    facts = _facts(fixture)
    result = _run(fixture, facts, clangd=(fixture.read("clangd"),))
    secondary = [f for f in result.facts if f.payload["result"]["callee"]["dispatch"] == "secondary_only"]
    assert len(secondary) == 1
    fact = secondary[0]
    assert fact.payload["producer"]["name"] == "clangd"
    assert fact.payload["admissibility"]["direct_eligible"] is False
    assert fact.payload["exact"] is False and fact.payload["coverage_status"] == "partial"
    assert any("not a CodeQL negative" in gap for gap in fact.payload["gaps"])
    assert fact.location.start_line == 8 and fact.location.ambiguous
    assert fact.payload["result"]["callee"]["symbol"] == fixture.ids["clangd:helper"]
    entity = fact.to_entity()
    assert entity.identity.kind.value == "call_site"
    kinds = {(r.kind, r.source_id, r.target_id) for r in result.relations}
    assert (RelationKind.CONTAINS, fixture.ids["clangd:process"], fact.identity.value) in kinds
    assert (RelationKind.CALLS, fact.identity.value, fixture.ids["clangd:helper"]) in kinds
    assert result.summary["secondary_only"] == {"clangd": 1}


def test_external_call_without_clangd_reference_is_not_covered(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    facts = _facts(fixture)
    result = _run(fixture, facts, clangd=(fixture.read("clangd"),))
    fact = _by_identity(result)[facts["external"].identity.value]
    assert fact.payload["cross_check"]["state"] == "not_covered"
    assert fact.payload["admissibility"]["direct_eligible"] is True


def test_dynamic_dispatch_candidate_clangd_cannot_confirm_is_partial(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    virtual = fixture.call("other", "process", "other(a)", dispatch="virtual_resolved")
    result = cross_check([virtual], CrossCheckInputs(clangd=(fixture.read("clangd"),)), target_snapshot=SNAPSHOT,
                         scope=SCOPE, sources=fixture.sources)
    fact = _by_identity(result)[virtual.identity.value]
    assert fact.payload["cross_check"]["state"] == "partial"
    assert not [r for r in result.relations if r.kind is RelationKind.CONTRADICTS]


def test_ir_name_only_agreement_is_agree_with_method(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    facts = _facts(fixture)
    result = _run(fixture, facts, llvm_ir=(fixture.read("ir"),))
    by_id = _by_identity(result)
    agree = by_id[facts["agree"].identity.value]
    assert agree.payload["cross_check"]["state"] == "agree"
    assert agree.payload["cross_check"]["producers"] == [
        {"name": "llvm-ir", "state": "agree", "method": METHOD_IR_NAME}]
    assert agree.payload["admissibility"]["direct_eligible"] is True
    derived = [r for r in result.relations if r.source_id == agree.identity.value]
    assert [(r.kind, r.target_id, r.exact) for r in derived] == [
        (RelationKind.DERIVED_FROM, fixture.ids["ir:helper"], False)]
    # IR cannot see external callees: absence is never a contradiction.
    external = by_id[facts["external"].identity.value]
    assert external.payload["cross_check"]["state"] == "not_covered"
    assert not [f for f in result.facts if f.payload["result"]["callee"]["dispatch"] == "secondary_only"]


def test_ir_edge_codeql_never_reports_is_secondary_only(tmp_path) -> None:
    fixture = build_secondary(tmp_path, ir_calls=(("process", "helper"), ("process", "other"), ("helper", "other")))
    facts = _facts(fixture)
    facts["helper_body"] = fixture.call("other", "helper", "x + 1", callee_symbol=None, callee_display="unrelated")
    result = _run(fixture, facts, llvm_ir=(fixture.read("ir"),))
    secondary = [f for f in result.facts if f.payload["result"]["callee"]["dispatch"] == "secondary_only"]
    assert [(f.payload["producer"]["name"], f.payload["result"]["caller"]["display"],
             f.payload["result"]["callee"]["display"]) for f in secondary] == [("llvm-ir", "helper", "other")]
    assert secondary[0].payload["admissibility"]["direct_eligible"] is False
    secondary[0].to_entity()


def test_clangd_disagreement_dominates_ir_agreement(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    facts = _facts(fixture)
    result = _run(fixture, facts, clangd=(fixture.read("clangd"),), llvm_ir=(fixture.read("ir"),))
    fact = _by_identity(result)[facts["disagree"].identity.value]
    assert fact.payload["cross_check"]["state"] == "disagree"
    assert [item["state"] for item in fact.payload["cross_check"]["producers"]] == ["disagree", "agree"]


def test_ast_call_expr_without_referenced_decl_is_not_covered(tmp_path) -> None:
    fixture = build_secondary(tmp_path, ast_calls=((None, 5), (None, 6)))
    facts = _facts(fixture)
    result = _run(fixture, facts, clang_ast=(fixture.read("ast"),))
    for fact in result.facts:
        assert fact.payload["cross_check"]["state"] == "not_covered"
        assert _producer(fact, "clang-ast")["detail"] == "Clang AST CallExpr nodes carry no referencedDecl"
        assert fact.payload["admissibility"]["direct_eligible"] is True


def test_ast_referenced_decl_name_agrees(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    facts = _facts(fixture)
    result = _run(fixture, facts, clang_ast=(fixture.read("ast"),))
    fact = _by_identity(result)[facts["agree"].identity.value]
    assert _producer(fact, "clang-ast") == {"name": "clang-ast", "state": "agree", "method": METHOD_AST_NAME}
    assert _by_identity(result)[facts["disagree"].identity.value].payload["cross_check"]["state"] == "not_covered"


def test_absent_secondary_shards_leave_every_fact_not_covered_and_eligible(tmp_path) -> None:
    fixture = build_secondary(tmp_path, clangd=None, ir_calls=None, ast_calls=None)
    facts = _facts(fixture)
    sink = fixture.sink("k")
    result = cross_check([*facts.values(), sink], CrossCheckInputs(), target_snapshot=SNAPSHOT, scope=SCOPE,
                         sources=fixture.sources)
    assert len(result.facts) == 4 and not result.relations
    for fact in result.facts:
        assert fact.payload["cross_check"] == {"rule": c.CROSS_CHECK_RULE, "state": "not_covered", "producers": []}
        assert fact.payload["admissibility"] == {"rule": c.ADMISSIBILITY_RULE, "direct_eligible": True,
                                                 "ineligibility_reasons": []}
        assert fact.payload["gaps"] == []


def test_non_call_families_are_never_cross_checked(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    sink = fixture.sink("k")
    stale = c.GraphFact(sink.identity, sink.name, {**sink.payload, "cross_check": {
        "rule": c.CROSS_CHECK_RULE, "state": "agree", "producers": ["clangd"]}}, sink.location)
    result = cross_check([stale], CrossCheckInputs(clangd=(fixture.read("clangd"),)), target_snapshot=SNAPSHOT,
                         scope=SCOPE, sources=fixture.sources)
    fact = _by_identity(result)[sink.identity.value]
    assert fact.payload["cross_check"]["state"] == "not_covered" and fact.payload["cross_check"]["producers"] == []


def test_codeql_symbols_link_to_clangd_by_definition_span_or_name(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    exact = fixture.symbol("helper")
    loose = fixture.symbol("other", needle="other", nth=1)  # same name and file, different span
    links, relations = link_symbols([exact, loose], (fixture.read("clangd"),), sources=fixture.sources)
    same_as = {(r.source_id, r.target_id): r for r in relations}
    assert same_as[(exact.identity.value, fixture.ids["clangd:helper"])].exact is True
    ambiguous = same_as[(loose.identity.value, fixture.ids["clangd:other"])]
    assert ambiguous.exact is False and ambiguous.payload["method"] == "name-and-file"
    assert links[(exact.identity.value, fixture.ids["clangd:helper"])] is True

    # Facts whose symbols are CodeQL-exported identities agree through the exact SAME_AS link.
    process = fixture.symbol("process")
    fact = fixture.call("helper", "process", "helper(n)", caller_symbol=process.identity.value,
                        callee_symbol=exact.identity.value)
    result = cross_check([fact], CrossCheckInputs(clangd=(fixture.read("clangd"),)), target_snapshot=SNAPSHOT,
                         scope=SCOPE, sources=fixture.sources, graph_symbols=[exact, process])
    assert _by_identity(result)[fact.identity.value].payload["cross_check"]["state"] == "agree"
    assert sum(1 for r in result.relations if r.kind is RelationKind.SAME_AS) == 2


def test_name_only_symbol_match_is_partial_not_agree(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    unknown = "asr:symbol:" + "c" * 64
    fact = fixture.call("helper", "process", "helper(n)", callee_symbol=unknown)
    result = cross_check([fact], CrossCheckInputs(clangd=(fixture.read("clangd"),)), target_snapshot=SNAPSHOT,
                         scope=SCOPE, sources=fixture.sources)
    assert _by_identity(result)[fact.identity.value].payload["cross_check"]["state"] == "partial"


def test_cross_check_is_deterministic_under_input_order_and_shard_row_order(tmp_path) -> None:
    first_fixture = build_secondary(tmp_path / "a")
    second_fixture = build_secondary(tmp_path / "b", seed=7)
    facts = list(_facts(first_fixture).values())
    inputs_a = CrossCheckInputs(clangd=(first_fixture.read("clangd"),), llvm_ir=(first_fixture.read("ir"),),
                                clang_ast=(first_fixture.read("ast"),))
    inputs_b = CrossCheckInputs(clangd=(second_fixture.read("clangd"),), llvm_ir=(second_fixture.read("ir"),),
                                clang_ast=(second_fixture.read("ast"),))
    one = cross_check(facts, inputs_a, target_snapshot=SNAPSHOT, scope=SCOPE, sources=first_fixture.sources)
    two = cross_check(list(reversed(facts)), inputs_b, target_snapshot=SNAPSHOT, scope=SCOPE,
                      sources=second_fixture.sources)
    assert [f.identity.value for f in one.facts] == [f.identity.value for f in two.facts]
    assert [dict(f.payload) for f in one.facts] == [dict(f.payload) for f in two.facts]
    assert [r.relation_id for r in one.relations] == [r.relation_id for r in two.relations]
    assert [r.relation_id for r in one.relations] == sorted(r.relation_id for r in one.relations)


def test_results_publish_into_a_graph_shard(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    result = _run(fixture, _facts(fixture), clangd=(fixture.read("clangd"),), llvm_ir=(fixture.read("ir"),))
    builder = IndexBuilder(tmp_path / "graph.sqlite", name="graph", fingerprint="f" * 64, target_snapshot=SNAPSHOT,
                           shard_id="graph-call-site")
    for fact in result.facts:
        builder.add_entity(fact.to_entity())
    for relation in result.relations:
        builder.add_relation(relation)
    assert len(builder.build()) == 64


def test_unlocated_clangd_occurrences_are_a_named_gap(tmp_path) -> None:
    fixture = build_secondary(tmp_path, clangd_occurrence_extra=2)
    result = _run(fixture, _facts(fixture), clangd=(fixture.read("clangd"),))
    assert any("2 clangd call references" in gap for gap in result.summary["gaps"])


def test_source_file_rejects_changed_bytes_and_maps_utf16_columns() -> None:
    source = SourceFile.from_bytes("aé\U0001F600b\n".encode())
    assert source.offset(1, 1) == 0 and source.offset(1, 2) == 1 and source.offset(1, 3) == 3
    assert source.offset(1, 5) == 7 and source.offset(1, 6) == 8 and source.offset(1, 7) is None
    with pytest.raises(ValueError):
        SourceFile("0" * 64, b"x")
    with pytest.raises(ValueError):
        cross_check([], CrossCheckInputs(), target_snapshot=SNAPSHOT, scope={}, sources={})


@pytest.mark.parametrize("encoding,mark", [("utf-16-le", b"\xff\xfe"), ("utf-16-be", b"\xfe\xff")],
                         ids=["little", "big"])
def test_source_file_maps_lines_and_columns_of_utf_16_source(encoding, mark) -> None:
    # In one byte order the bytes of U+0A0D U+0D0A hold a newline across two characters; that ends no line.
    lines = ["a\u00e9\U0001f600b", "\u0a0d\u0d0a\u0a00\u000b", "last"]
    data = mark + "\n".join(lines).encode(encoding)
    source = SourceFile.from_bytes(data)
    assert (source.utf_16, source.line_count) == (encoding, 3)
    assert [data[start:source.line_end(number)].decode(encoding) for number, start in enumerate(source.line_starts, 1)
            ] == ["\ufeff" + lines[0], *lines[1:]]
    # The mark is the first column of line 1; the emoji takes two columns and is never cut in half.
    assert [source.offset(1, column) for column in range(1, 9)] == [0, 2, 4, 6, 10, 10, 12, None]
    assert source.offset(3, 5) == len(data) and source.offset(3, 6) is None
    assert source.encode("b") == "b".encode(encoding)


def test_source_file_treats_malformed_utf_16_as_before() -> None:
    source = SourceFile.from_bytes(b"\xff\xfea\nb")
    assert (source.utf_16, source.line_starts, source.line_end(1)) == (None, (0, 4), 3)


# --------------------------------------------------------------------------- tree-sitter (T-5016)


def test_tree_sitter_agrees_at_the_exact_call_span_with_the_written_callee_name(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    facts = _facts(fixture)
    result = _run(fixture, facts, tree_sitter=(fixture.read("tree_sitter"),))
    by_id = _by_identity(result)
    agree = by_id[facts["agree"].identity.value]
    assert agree.payload["cross_check"]["state"] == "agree"
    assert _producer(agree, "tree-sitter") == {"name": "tree-sitter", "state": "agree", "method": METHOD_TREE_SITTER_SPAN}
    assert agree.payload["admissibility"]["direct_eligible"] is True
    derived = [r for r in result.relations if r.kind is RelationKind.DERIVED_FROM and r.source_id == agree.identity.value]
    assert [(r.target_id, r.exact) for r in derived] == [(fixture.ids["ts:call:helper(n)#0"], True)]
    # An external callee CodeQL cannot resolve is still a call expression syntax saw: agree, not not_covered.
    external = by_id[facts["external"].identity.value]
    assert external.payload["cross_check"]["state"] == "agree"
    assert result.summary["producers"] == {"tree-sitter": [fixture.read("tree_sitter").upstream]}
    agree.to_entity()


def test_tree_sitter_written_name_that_differs_is_partial_never_a_contradiction(tmp_path) -> None:
    fixture = build_secondary(tmp_path, tree_sitter_calls=(("process", "callback", "other(a)", 0),))
    facts = {**_facts(fixture), "disagree": fixture.call("other", "process", "other(a)",
                                                       dispatch="function_pointer_resolved")}
    result = _run(fixture, facts, tree_sitter=(fixture.read("tree_sitter"),))
    fact = _by_identity(result)[facts["disagree"].identity.value]
    assert fact.payload["cross_check"]["state"] == "partial"
    producer = _producer(fact, "tree-sitter")
    assert producer["state"] == "partial" and "callback" in producer["detail"] and "do not resolve" in producer["detail"]
    assert not [r for r in result.relations if r.kind is RelationKind.CONTRADICTS]
    assert "cross_check_partial" in fact.payload["admissibility"]["ineligibility_reasons"]
    # A span syntax never saw is not covered, with the reason named.
    other = _by_identity(result)[facts["agree"].identity.value]
    assert _producer(other, "tree-sitter")["detail"] == "no syntax call expression at this span"


def test_tree_sitter_call_without_a_codeql_call_site_is_a_bounded_secondary_only_fact(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    facts = _facts(fixture)
    result = _run(fixture, facts, tree_sitter=(fixture.read("tree_sitter"),))
    secondary = [f for f in result.facts if f.payload["result"]["callee"]["dispatch"] == "secondary_only"]
    assert len(secondary) == 1  # ``return helper(b)`` on line 8 has no CodeQL call_site in the fixture facts
    fact = secondary[0]
    assert fact.payload["producer"]["name"] == "tree-sitter"
    assert fact.payload["result"]["secondary"]["written_name"] == "helper"
    assert fact.payload["result"]["caller"]["symbol"] == fixture.ids["ts:def:process"]
    assert fact.payload["admissibility"]["direct_eligible"] is False and fact.payload["exact"] is False
    assert fact.location.start_line == 8 and not fact.location.ambiguous
    assert any("not a CodeQL negative" in gap for gap in fact.payload["gaps"])
    assert result.summary["secondary_only"] == {"tree-sitter": 1}
    kinds = {(r.kind, r.source_id, r.target_id) for r in result.relations}
    assert (RelationKind.CONTAINS, fixture.ids["ts:def:process"], fact.identity.value) in kinds
    fact.to_entity()


def test_a_scope_covered_by_its_tree_sitter_and_clangd_shards_has_no_not_covered_call_site(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    facts = _facts(fixture)
    result = _run(fixture, facts, clangd=(fixture.read("clangd"),), tree_sitter=(fixture.read("tree_sitter"),))
    checked = [fact for fact in result.facts if fact.identity.value in {f.identity.value for f in facts.values()}]
    assert len(checked) == 3
    assert result.summary["states"]["not_covered"] == 0
    for fact in checked:
        assert fact.payload["cross_check"]["state"] in {"agree", "disagree", "partial"}
        assert {item["name"] for item in fact.payload["cross_check"]["producers"]} == {"clangd", "tree-sitter"}
    by_id = _by_identity(result)
    assert by_id[facts["agree"].identity.value].payload["cross_check"]["state"] == "agree"
    assert by_id[facts["disagree"].identity.value].payload["cross_check"]["state"] == "disagree"  # clangd contradicts
    assert by_id[facts["external"].identity.value].payload["cross_check"]["state"] == "agree"     # syntax saw memcpy
    assert set(result.summary["producers"]) == {"clangd", "tree-sitter"}


def test_tree_sitter_shard_for_other_files_leaves_every_fact_not_covered_with_the_reason(tmp_path) -> None:
    fixture = build_secondary(tmp_path, tree_sitter_calls=())
    facts = _facts(fixture)
    result = _run(fixture, facts, tree_sitter=(fixture.read("tree_sitter"),))
    for fact in _by_identity(result).values():
        if fact.identity.value in {f.identity.value for f in facts.values()}:
            assert fact.payload["cross_check"]["state"] == "not_covered"
            assert _producer(fact, "tree-sitter")["detail"] == "no syntax call expression at this span"
    assert result.summary["secondary_only"] == {}


def _source_check(fixture, text, calls, syntax, *, scope=SCOPE):
    """Cross-check CodeQL calls ``(display, dispatch, start, text)`` with syntax calls ``(start, text, callee)``."""
    path = "src/app.cpp"
    fixture.sources[path] = SourceFile.from_bytes(text.encode())
    whole = fixture.location("src/net.c", "helper(n)")

    def location(start, written):
        assert text.startswith(written, start)
        line = text.count("\n", 0, start) + 1
        return replace(whole, path=path, file_sha256=fixture.sources[path].sha256, start_byte=start,
                       end_byte=start + len(written), start_line=line, end_line=line,
                       start_column=start + 1, end_column=start + 1 + len(written))

    facts = []
    for display, dispatch, start, written in calls:
        fact = fixture.call("other", "process", "other(a)", callee_display=display, dispatch=dispatch)
        identity = LogicalIdentity.derive(fact.identity.kind, SNAPSHOT, {"display": display, "start": start})
        facts.append(replace(fact, identity=identity, location=location(start, written)))
    rows = [{"identity": LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"ordinal": ordinal}).value,
             "kind": "ast_node", "location": asdict(location(start, written)),
             "payload": {"syntax": {"category": "call_expression", "written_name": callee, "enclosing_definition": None,
                                    "name_span": {"start_byte": start, "end_byte": start + len(callee)}}}}
            for ordinal, (start, written, callee) in enumerate(syntax)]
    shard = SecondaryShard(c.Producer.TREE_SITTER, "analysis", "app", "e" * 64, tuple(rows))
    result = cross_check(facts, CrossCheckInputs(tree_sitter=(shard,)), target_snapshot=SNAPSHOT, scope=scope,
                         sources=fixture.sources)
    by_id = _by_identity(result)
    targets = {r.source_id: r.target_id for r in result.relations if r.kind is RelationKind.DERIVED_FROM and r.exact}
    matched = [targets.get(fact.identity.value) for fact in facts]
    return result, [by_id[fact.identity.value] for fact in facts], [
        None if target is None else [row["identity"] for row in rows].index(target) for target in matched]


@pytest.mark.parametrize("text, calls, syntax, matched, only", [
    pytest.param("box.Name(1);", [("Box::Name", 4, "Name")], [(0, "box.Name(1)", "box.Name")], [0], 0, id="member"),
    pytest.param("make(1)\r\n  ->Name();", [("Box::Name", 13, "Name")],
                 [(0, "make(1)\r\n  ->Name()", "make(1)\r\n  ->Name"), (0, "make(1)", "make")], [0], 1, id="arrow-crlf"),
    pytest.param("ns::pick<int>(2);", [("ns::pick<int>", 4, "pick")],
                 [(0, "ns::pick<int>(2)", "ns::pick<int>")], [0], 0, id="qualified-template"),
    pytest.param("ns::pick<int>(2);", [("ns::pick<int>(int)", 0, "ns::pick<int>")],
                 [(0, "ns::pick<int>(2)", "ns::pick<int>")], [0], 0, id="qualified-name-span"),
    pytest.param("a.f(b.f());", [("B::f", 6, "f"), ("A::f", 2, "f")],
                 [(0, "a.f(b.f())", "a.f"), (4, "b.f()", "b.f")], [1, 0], 0, id="nested-same-name"),
    pytest.param("a.f(b.f());", [("B::f", 6, "f")],
                 [(0, "a.f(b.f())", "a.f"), (4, "b.f()", "b.f")], [1], 1, id="outer-call-not-credited"),
    pytest.param("x.f().f();", [("X::f", 2, "f"), ("Y::f", 6, "f")],
                 [(0, "x.f().f()", "x.f().f"), (0, "x.f()", "x.f")], [1, 0], 0, id="chained"),
    pytest.param("x.f().f();", [("X::f", 0, "x.f")],
                 [(0, "x.f().f()", "x.f().f"), (0, "x.f()", "x.f")], [1], 1, id="chained-receiver-start"),
    pytest.param("p->operator bool();", [("P::operator bool", 3, "operator bool")],
                 [(0, "p->operator bool()", "p->operator bool")], [0], 0, id="operator"),
    pytest.param("run(name);", [("other::name", 4, "name")], [(0, "run(name)", "run")], [None], 1, id="argument"),
    pytest.param("box.Name(1);", [("Text::~Text", 4, "Name")],
                 [(0, "box.Name(1)", "box.Name")], [None], 1, id="implicit-call-at-the-name"),
])
def test_a_cpp_call_located_at_its_callee_name_matches_the_call_that_writes_it(
        tmp_path, text, calls, syntax, matched, only) -> None:
    calls = [(display, "direct", start, written) for display, start, written in calls]
    result, facts, targets = _source_check(build_secondary(tmp_path), text, calls, syntax)
    assert targets == matched
    for fact, target in zip(facts, matched):
        expected = ("not_covered", METHOD_TREE_SITTER_SPAN) if target is None else ("agree", METHOD_TREE_SITTER_NAME)
        assert (fact.payload["cross_check"]["state"], _producer(fact, "tree-sitter")["method"]) == expected
        assert fact.payload["admissibility"]["direct_eligible"] is True
    assert result.summary["secondary_only"] == ({"tree-sitter": only} if only else {})


@pytest.mark.parametrize("display, dispatch, state", [
    ("Text::Text", "direct", "not_covered"), ("va::~va", "direct", "not_covered"),
    ("Text::operator const char *", "direct", "not_covered"), ("AssertFailed", "external_undefined", "not_covered"),
    ("known", "direct", "agree"), ("target", "function_pointer_resolved", "partial"),
])
def test_another_name_written_at_an_implicit_or_macro_call_does_not_block_it(tmp_path, display, dispatch, state) -> None:
    calls = [(display, dispatch, 0, "known(x)")]
    result, (fact,), _ = _source_check(build_secondary(tmp_path), "known(x);", calls, [(0, "known(x)", "known")])
    assert fact.payload["cross_check"]["state"] == state
    assert fact.payload["admissibility"]["direct_eligible"] is (state != "partial")
    assert result.summary["secondary_only"] == {}  # CodeQL does report a call at this span
    fact.to_entity()


@pytest.mark.parametrize("prefix, state", [("", "partial"), ("# define known(x) inner(x)\n", "not_covered")],
                         ids=["function", "macro"])
def test_another_function_written_at_the_span_stays_partial_unless_it_is_a_macro(tmp_path, prefix, state) -> None:
    text, at = f"{prefix}known(x); known(y);", len(prefix)
    calls = [("inner", "direct", at, "known(x)"), ("known", "direct", at + 10, "known(y)")]
    syntax = [(at, "known(x)", "known"), (at + 10, "known(y)", "known")]
    _, (fact, _known), _ = _source_check(build_secondary(tmp_path), text, calls, syntax)
    assert fact.payload["cross_check"]["state"] == state


def test_callee_name_matching_applies_to_c_and_cpp_scopes_only(tmp_path) -> None:
    text = "box.Name(1); known(x);"
    calls = [("Box.Name", "direct", 4, "Name"), ("inner", "direct", 13, "known(x)")]
    syntax = [(0, "box.Name(1)", "box.Name"), (13, "known(x)", "known")]
    result, facts, _ = _source_check(build_secondary(tmp_path), text, calls, syntax,
                                     scope={**SCOPE, "language": "java"})
    assert [fact.payload["cross_check"]["state"] for fact in facts] == ["not_covered", "partial"]
    assert result.summary["secondary_only"] == {"tree-sitter": 1}


def test_memory_does_not_grow_with_the_syntax_rows_no_comparison_uses(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    facts = _facts(fixture)
    builder = IndexBuilder(tmp_path / "large.sqlite", name="analysis", fingerprint="f" * 64,
                           target_snapshot=SNAPSHOT, shard_id="large")
    # Other syntax in the file CodeQL exported calls in, and calls in a file it exported none in.
    rows = [("identifier", fixture.location("src/net.c", "helper(n)")),
            ("call_expression", replace(fixture.location("src/net.c", "helper(n)"), path="src/io.c"))]
    for ordinal in range(3000):
        category, location = rows[ordinal % 2]
        builder.add_entity(EntityRecord(
            LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"ordinal": ordinal}), str(ordinal), category, "",
            {"syntax": {"category": category, "written_name": "helper"}, "padding": "x" * 4096}, location))
    builder.build()
    shard = {"name": "analysis", "shard_id": "large", "sha256": "e" * 64, "relative_path": "large.sqlite"}
    tracemalloc.start()
    try:
        large = read_secondary(ShardSet(tmp_path, [shard]), shard, c.Producer.TREE_SITTER)
        shards = (fixture.read("tree_sitter"), large)
        result = _run(fixture, facts, tree_sitter=shards)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 3_000_000  # the shard holds more than 12 MB of payload
    held = tuple(replace(item, entities=tuple(item.entities), relations=tuple(item.relations)) for item in shards)
    assert _run(fixture, facts, tree_sitter=held) == result


@pytest.mark.parametrize("located", [None, False], ids=["no-calls", "no-exact-span"])
def test_syntax_shards_are_not_read_when_no_call_has_an_exact_span(tmp_path, monkeypatch, located) -> None:
    fixture = build_secondary(tmp_path)
    facts = {} if located is None else {name: replace(fact, location=None) for name, fact in _facts(fixture).items()}
    shard = fixture.read("tree_sitter")

    def refuse(self, _shard):
        raise AssertionError("a shard was read with nothing to compare")

    monkeypatch.setattr(ShardSet, "_open_shard", refuse)
    result = _run(fixture, facts, tree_sitter=(shard,), clang_ast=(replace(shard, producer=c.Producer.CLANG_AST),))
    assert result.relations == () and len(result.facts) == len(facts)
    assert result.summary["producers"]["tree-sitter"] == [shard.upstream]
    assert result.summary["gaps"] == []
    assert {_producer(fact, "tree-sitter")["detail"] for fact in result.facts} <= {"the fact has no exact call span"}
    assert {fact.payload["cross_check"]["state"] for fact in result.facts} <= {"not_covered"}


def test_scopes_sharing_a_syntax_shard_read_its_calls_once_and_get_the_results_of_a_direct_read(
        tmp_path, monkeypatch) -> None:
    fixture = build_secondary(tmp_path)
    fixture.sources["src/\u00e4.c"] = fixture.sources["src/io.c"]
    builder = IndexBuilder(tmp_path / "mixed.sqlite", name="analysis", fingerprint="f" * 64,
                           target_snapshot=SNAPSHOT, shard_id="mixed")
    spans = [("src/net.c", "helper(b)", "helper"), ("src/net.c", "helper(n)", "h\u00e9lper"),
             ("src/net.c", "other(a)", None), ("src/\u00e4.c", "read(0, buf, sizeof buf)", "read"),
             ("src/io.c", "read(0, buf, sizeof buf)", "read")]
    for ordinal, (path, needle, written) in enumerate(spans):
        syntax = {"category": "call_expression", "written_name": written, "enclosing_definition": None}
        builder.add_entity(EntityRecord(
            LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"ordinal": ordinal}), str(ordinal),
            "call_expression", "", {"syntax": syntax, "note": ordinal}, fixture.location(path, needle)))
    builder.build()
    shard = {"name": "analysis", "shard_id": "mixed", "sha256": "e" * 64, "relative_path": "mixed.sqlite"}
    shard_set = ShardSet(tmp_path, [shard])
    # Two databases of one source tree: the second one also holds a file the first one does not.
    scopes = [({**SCOPE, "scope_id": "codeql-a"}, ("src/net.c",)),
              ({**SCOPE, "scope_id": "codeql-b"}, ("src/net.c", "src/\u00e4.c"))]
    facts = [*_facts(fixture).values(), fixture.call("memcpy", "process", "memcpy(out, buf, k)", path="src/\u00e4.c",
                                                     dispatch="external_undefined", callee_symbol=None)]

    def run(shared=None):
        return [cross_check([fact for fact in facts if fact.location.path in paths], CrossCheckInputs(tree_sitter=(
            read_secondary(shard_set, shard, c.Producer.TREE_SITTER, shared=shared),)), target_snapshot=SNAPSHOT,
            scope=scope, sources={path: fixture.sources[path] for path in paths}) for scope, paths in scopes]

    direct = run()
    opened = []
    monkeypatch.setattr(ShardSet, "_open_shard", lambda self, item, _open=ShardSet._open_shard: (
        opened.append(item["shard_id"]), _open(self, item))[1])
    with SharedSyntaxCalls(tmp_path, {path for _, paths in scopes for path in paths}) as shared:
        assert run(shared) == direct
        # One read of the calls for both scopes, and one look at the located paths for each.
        assert opened == ["mixed"] * 3
        with pytest.raises(ValueError, match="outside the files"):
            list(shared.rows(read_secondary(shard_set, shard, c.Producer.TREE_SITTER).entities, {"src/io.c"}))
    assert not list(tmp_path.glob("syntax-calls-*"))

    # The same missing call is one fact per scope, under its own identity, and no relation crosses the scopes.
    only = [{fact.identity.value for fact in result.facts} - {fact.identity.value for fact in facts}
            for result in direct]
    assert [len(item) for item in only] == [1, 2] and not only[0] & only[1]
    ends = [{end for r in result.relations for end in (r.source_id, r.target_id)} for result in direct]
    assert not ends[0] & only[1] and not ends[1] & only[0]
