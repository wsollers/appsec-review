"""T-5211: real recorded CST and small producer-shaped control-flow regressions."""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
import sqlite3

import pytest
from jsonschema import Draft202012Validator

from appsec_review.jobs.job_tree_sitter_ast import cfg
from appsec_review.jobs.job_tree_sitter_ast.model import GrammarLock, Scope
from appsec_review.jobs.job_tree_sitter_ast.normalize import normalize_scope


def node(kind, *children, text=None, field=None):
    return {"type": kind, "children": list(children), "text": text, "field": field}


def block(*children, field="body"):
    return node("statement_block", *children, field=field)


def call(name):
    return node("expression_statement", node(
        "call_expression", node("identifier", text=name, field="function"),
        node("arguments", text="()", field="arguments"),
    ))


def branch(yes, no=None):
    children = [node("identifier", text="flag", field="condition"),
                block(yes, field="consequence")]
    if no is not None:
        children.append(block(no, field="alternative"))
    return node("if_statement", *children)


def try_finally(body, cleanup=None, catch=None):
    children = [block(body)]
    if catch is not None:
        children.append(node("catch_clause", block(catch)))
    children.append(node("finally_clause", block(cleanup if cleanup is not None else call("cleanup"))))
    return node("try_statement", *children)


def function(*statements):
    return node("program", node(
        "function_declaration", node("identifier", text="f", field="name"), block(*statements),
    ))


def lower(*statements):
    return cfg.synthesize_file_cfg(function(*statements), language="javascript").functions[0]


def reachable(fn, start, blocked=()):
    seen = set()
    todo = [start]
    while todo:
        current = todo.pop()
        if current in seen or current in blocked:
            continue
        seen.add(current)
        todo.extend(e.target_node_id for e in fn.edges if e.source_node_id == current)
    return seen


def calls(fn, name):
    return {n.node_id for n in fn.nodes if name in n.calls and n.kind == "statement"}


def recorded(path):
    base = Path("tests/fixtures/review_prioritization")
    record = json.loads(gzip.decompress((base / "ast-golden.json.gz").read_bytes()))["files"][path]
    data = (base / "target" / path).read_bytes()
    assert hashlib.sha256(data).hexdigest() == record["sha256"]
    assert not record["root_has_error"]
    result = cfg.synthesize_file_cfg(record["nodes"], data, language=record["grammar"],
                                     path=path, file_sha256=record["sha256"])
    return result


def test_recorded_rust_early_return_guard_survives_statement_wrappers():
    fn = next(f for f in recorded("rust/src/wire.rs").functions if f.function_name == "read_header")
    guard = next(n for n in fn.nodes if n.kind == "branch")
    assert guard.guard_expression == "buf.len() < 5"
    assert guard.early_exit
    returned = next(n for n in fn.nodes if n.kind == "return")
    access = next(n for n in fn.nodes if n.statement_text.startswith("let kind"))
    assert access.node_id not in reachable(fn, returned.node_id)
    assert [(g.branch_node_id, g.branch_arm) for g in access.guard_dominators] == [
        (guard.node_id, "false_branch")]
    assert fn.to_summary()["coverage_status"] == "complete"


def test_recorded_rust_loop_and_break_are_executable_not_opaque_statements():
    fn = next(f for f in recorded("rust/src/lib.rs").functions if f.function_name == "walk")
    loop = next(n for n in fn.nodes if n.kind == "loop_header")
    assert loop.guard_expression is None
    jump = next(n for n in fn.nodes if n.ast_type == "break_expression")
    assert any(e.source_node_id == jump.node_id and e.edge_kind == "break_edge" for e in fn.edges)
    assert len([n for n in fn.nodes if n.kind == "branch"]) == 3
    assert not any(e.source_node_id == loop.node_id and e.edge_kind == "false_branch" for e in fn.edges)


@pytest.mark.parametrize("kind", ["return_expression", "break_expression", "continue_expression"])
def test_rust_wrapped_terminator_does_not_fall_through(kind):
    wrapped = node("expression_statement", node(kind, text=kind.split("_")[0]),
                   {"type": ";", "named": False})
    tree = node("source_file", node(
        "function_item", node("identifier", text="f", field="name"),
        node("block", node("expression_statement", node(
            "loop_expression", node("block", wrapped, call("unreachable"), field="body"),
        )), call("after"), field="body"),
    ))
    fn = cfg.synthesize_file_cfg(tree, language="rust").functions[0]
    jump = next(n for n in fn.nodes if n.ast_type == kind)
    assert not calls(fn, "unreachable")
    expected = {"return_expression": "return_exit", "break_expression": "break_edge",
                "continue_expression": "continue_edge"}[kind]
    assert any(e.source_node_id == jump.node_id and e.edge_kind == expected for e in fn.edges)


@pytest.mark.parametrize("kind", ["return_statement", "throw_statement", "break_statement", "continue_statement"])
def test_finally_runs_before_every_pending_abrupt_completion(kind):
    body = try_finally(node(kind, text=kind))
    if kind in {"break_statement", "continue_statement"}:
        body = node("while_statement", node("identifier", text="again", field="condition"), block(body))
    fn = lower(body, call("after"))
    abrupt = next(n for n in fn.nodes if n.ast_type == kind)
    cleanup = calls(fn, "cleanup")
    assert cleanup & reachable(fn, abrupt.node_id)
    destinations = {e.target_node_id for e in fn.edges
                    if e.source_node_id in cleanup and e.edge_kind in {
                        "return_exit", "exception_edge", "break_edge", "continue_edge"}}
    assert destinations
    assert not (destinations & reachable(fn, abrupt.node_id, cleanup))
    if kind in {"return_statement", "throw_statement"}:
        assert not (calls(fn, "after") & reachable(fn, abrupt.node_id))


def test_finally_preserves_distinct_return_and_normal_continuations():
    fn = lower(try_finally(branch(node("return_statement", text="return 1"), call("normal"))), call("after"))
    ret = next(n for n in fn.nodes if n.kind == "return")
    assert calls(fn, "cleanup") & reachable(fn, ret.node_id)
    assert not (calls(fn, "after") & reachable(fn, ret.node_id))
    normal = next(iter(calls(fn, "normal")))
    assert calls(fn, "after") & reachable(fn, normal)
    assert not (calls(fn, "after") & reachable(fn, normal, calls(fn, "cleanup")))


def test_finally_return_overrides_pending_exception_and_break():
    body = branch(node("throw_statement", text="throw error"), node("break_statement", text="break"))
    fn = lower(node("while_statement", node("identifier", text="again", field="condition"),
                    block(try_finally(body, node("return_statement", text="return 2")))), call("after"))
    for abrupt in [n for n in fn.nodes if n.ast_type in {"throw_statement", "break_statement"}]:
        reached = reachable(fn, abrupt.node_id)
        assert any(n.node_id in reached and n.kind == "return" for n in fn.nodes)
        assert not calls(fn, "after") & reached


def test_nested_finally_runs_inner_then_outer_before_return():
    fn = lower(try_finally(try_finally(node("return_statement", text="return 1"), call("inner")),
                          call("outer")))
    ret = next(n for n in fn.nodes if n.kind == "return")
    inner, outer = calls(fn, "inner"), calls(fn, "outer")
    assert inner & reachable(fn, ret.node_id)
    assert outer & reachable(fn, ret.node_id)
    assert not outer & reachable(fn, ret.node_id, inner)
    assert fn.exit_node_id not in reachable(fn, ret.node_id, outer)


def test_local_loop_break_does_not_run_enclosing_finally_early():
    loop = node("while_statement", node("identifier", text="again", field="condition"),
                block(node("break_statement", text="break")))
    fn = lower(try_finally(block(loop, call("still_in_try"))))
    jump = next(n for n in fn.nodes if n.ast_type == "break_statement")
    assert calls(fn, "still_in_try") & reachable(fn, jump.node_id)
    assert not calls(fn, "cleanup") & reachable(fn, jump.node_id, calls(fn, "still_in_try"))


def test_throw_reaches_local_catch_before_finally_and_outer_catch_after_finally():
    inner = try_finally(node("throw_statement", text="throw first"),
                        call("cleanup"), node("throw_statement", text="throw second"))
    outer = node("try_statement", block(inner), node("catch_clause", block(call("outer_catch"))))
    fn = lower(outer)
    first = next(n for n in fn.nodes if n.statement_text == "throw first")
    second = next(n for n in fn.nodes if n.statement_text == "throw second")
    assert second.node_id in reachable(fn, first.node_id, calls(fn, "cleanup"))
    assert not calls(fn, "outer_catch") & reachable(fn, second.node_id, calls(fn, "cleanup"))
    assert calls(fn, "outer_catch") & reachable(fn, second.node_id)


def test_noncall_expression_keeps_conservative_catch_reachability():
    read = node("lexical_declaration", node(
        "variable_declarator", node("identifier", text="x", field="name"),
        node("member_expression", node("identifier", text="obj", field="object"),
             node("property_identifier", text="field", field="property"), field="value")))
    fn = lower(node("try_statement", block(read), node("catch_clause", block(call("recover")))))
    assert calls(fn, "recover") & reachable(fn, fn.entry_node_id)


@pytest.mark.parametrize("transfer", [None, "continue_statement", "break_statement"])
def test_do_while_executes_body_before_condition_and_continue_tests_condition(transfer):
    statements = [call("work")]
    if transfer:
        statements.append(node(transfer, text=transfer))
    fn = lower(node("do_statement", block(*statements), node("false", text="false", field="condition")),
               call("after"))
    work = next(n for n in fn.nodes if n.node_id in calls(fn, "work"))
    condition = next(n for n in fn.nodes if n.kind == "loop_header")
    assert fn.exit_node_id not in reachable(fn, fn.entry_node_id, {work.node_id})
    assert not work.guard_dominators
    if transfer == "continue_statement":
        jump = next(n for n in fn.nodes if n.ast_type == transfer)
        assert any(e.source_node_id == jump.node_id and e.target_node_id == condition.node_id
                   and e.edge_kind == "continue_edge" for e in fn.edges)
    elif transfer == "break_statement":
        jump = next(n for n in fn.nodes if n.ast_type == transfer)
        assert condition.node_id not in reachable(fn, jump.node_id)


def test_cfg_cap_reports_partial_without_inventing_exit_or_guard_proofs():
    assert cfg.MAX_CFG_NODES_PER_FUNCTION == 8192
    with cfg.cfg_limits_context(max_blocks_per_function=64):
        fn = lower(branch(call("first")), *(call(f"s{i}") for i in range(66)))
    summary = fn.to_summary()
    assert len(fn.nodes) == 64
    assert summary["truncated"] is True
    assert summary["coverage_status"] == "partial"
    assert "cfg_node_limit_reached" in summary["gaps"]
    assert not any(n.guard_dominators for n in fn.nodes)
    assert fn.exit_node_id not in reachable(fn, fn.entry_node_id)


@pytest.mark.parametrize("statements", [5, 6])
def test_cfg_cap_includes_entry_exit_without_marking_exact_fit_partial(monkeypatch, statements):
    monkeypatch.setattr(cfg, "MAX_CFG_NODES_PER_FUNCTION", 7)
    fn = lower(*(call(f"work{i}") for i in range(statements)))
    assert len(fn.nodes) == 7
    assert fn.to_summary()["truncated"] == (statements == 6)
    assert (fn.exit_node_id in reachable(fn, fn.entry_node_id)) == (statements == 5)


@pytest.mark.parametrize("kind", ["if_statement", "try_statement", "do_statement"])
def test_node_cap_also_bounds_recursive_branch_handler_and_finally_allocation(monkeypatch, kind):
    monkeypatch.setattr(cfg, "MAX_CFG_NODES_PER_FUNCTION", 7)
    if kind == "if_statement":
        body = branch(branch(branch(call("yes"), call("no")), call("else")), call("other"))
    elif kind == "try_statement":
        body = try_finally(branch(node("return_statement", text="return 1"), call("normal")))
    else:
        body = node("do_statement", block(branch(call("yes"), call("no"))),
                    node("identifier", text="again", field="condition"))
    fn = lower(body, call("after"))
    assert len(fn.nodes) <= 7
    assert fn.to_summary()["coverage_status"] == "partial"
    assert fn.to_summary()["truncated"]


def test_recorded_goto_and_label_are_explicitly_unmodeled():
    fn = next(f for f in recorded("native/src/codec.c").functions
              if any(n.ast_type == "goto_statement" for n in f.nodes))
    summary = fn.to_summary()
    assert summary["coverage_status"] == "partial"
    assert {"goto_statement", "labeled_statement"} <= set(summary["unmodeled_constructs"])
    assert summary["gaps"]
    assert not any(n.guard_dominators for n in fn.nodes)


@pytest.mark.parametrize("kind", ["if_statement", "while_statement", "do_statement", "switch_statement"])
def test_missing_condition_is_not_invented_from_body(kind):
    fn = lower(node(kind, block(call("work"), field="consequence" if kind == "if_statement" else "body")),
               call("after"))
    control = next(n for n in fn.nodes if n.ast_type == kind)
    assert control.guard_expression is None
    assert control.guard_polarity is None
    assert fn.to_summary()["coverage_status"] == "partial"
    assert f"cfg_missing_condition:{kind}" in fn.to_summary()["gaps"]


def test_partial_manifest_retains_function_gaps_and_validates(tmp_path):
    result = cfg.synthesize_file_cfg(function(node("goto_statement", text="goto done")), language="javascript")
    refs, counts = cfg.write_scope_cfg_artifacts(
        run_root=tmp_path, cfg_dir=tmp_path / "cfg", scope_id="scope", language="JavaScript",
        grammar="javascript", target_snapshot="a" * 64, file_results=[result],
    )
    manifest = json.loads((tmp_path / refs["manifest"]["path"]).read_text())
    assert counts["cfg_partial_functions"] == 1
    assert counts["cfg_unmodeled_constructs"] == 1
    assert manifest["functions"][0]["gaps"] == ["cfg_unmodeled_construct:goto_statement"]
    schema = json.loads(Path("docs/schemas/tree-sitter-ast/tree-sitter-cfg.schema.json").read_text())
    Draft202012Validator(schema).validate(manifest)


def test_missing_parser_token_condition_is_partial_not_a_guard():
    condition = {**node("identifier", field="condition"), "missing": True}
    fn = lower(node("if_statement", condition, block(call("sink"), field="consequence")))
    assert fn.to_summary()["gaps"] == ["cfg_missing_condition:if_statement"]
    assert not fn.guard_count
    assert not any(n.guard_dominators for n in fn.nodes)


def test_rust_match_arm_values_and_outer_loop_break_survive_wrappers():
    # Rust match_arm uses pattern and value fields; value is the executed body.
    match = node("match_expression", node("identifier", text="value", field="value"),
                 node("match_block",
                      node("match_arm", node("match_pattern", text="Some(x)", field="pattern"),
                           node("block", node("expression_statement", node("break_expression", text="break")),
                                field="value")),
                      node("match_arm", node("match_pattern", text="_", field="pattern"),
                           node("call_expression", node("identifier", text="work", field="function"),
                                field="value"), text="_ => work()"), field="body"))
    tree = node("source_file", node(
        "function_item", node("identifier", text="f", field="name"),
        node("block", node("expression_statement", node(
            "loop_expression", node("block", node("expression_statement", match),
                                    call("in_loop"), field="body"))),
             call("after_loop"), field="body")))
    fn = cfg.synthesize_file_cfg(tree, language="rust").functions[0]
    jump = next(n for n in fn.nodes if n.ast_type == "break_expression")
    assert calls(fn, "after_loop") & reachable(fn, jump.node_id)
    assert not calls(fn, "in_loop") & reachable(fn, jump.node_id)
    assert any("work" in n.calls for n in fn.nodes)
    assert fn.to_summary()["coverage_status"] == "complete"


@pytest.mark.parametrize("kind", ["break_expression", "continue_expression"])
def test_unsupported_rust_labeled_transfer_never_guesses_inner_loop_target(kind):
    tree = node("source_file", node(
        "function_item", node("block", node(
            "loop_expression", node("block", node("expression_statement", node(
                kind, node("label", text="'outer"), text=f"{kind} 'outer")),
                call("unreachable"), field="body")), field="body")))
    fn = cfg.synthesize_file_cfg(tree, language="rust").functions[0]
    jump = next(n for n in fn.nodes if n.ast_type == kind)
    assert fn.to_summary()["coverage_status"] == "partial"
    assert not any(e.source_node_id == jump.node_id for e in fn.edges)
    assert not calls(fn, "unreachable")


def test_unlowered_control_in_expression_is_a_named_gap():
    call_with_if_arg = node(
        "expression_statement",
        node(
            "call_expression",
            node("identifier", text="consume", field="function"),
            node(
                "arguments",
                node(
                    "if_expression",
                    node("identifier", text="flag", field="condition"),
                    node("block", node("return_expression", text="return"), field="consequence"),
                ),
                field="arguments",
            ),
        ),
    )
    tree = node("source_file", node(
        "function_item", node("block", call_with_if_arg, call("after"), field="body")))
    fn = cfg.synthesize_file_cfg(tree, language="rust").functions[0]
    assert "if_expression" in fn.to_summary()["unmodeled_constructs"]
    assert fn.to_summary()["coverage_status"] == "partial"
    assert not any(n.guard_dominators for n in fn.nodes)


def test_rust_let_value_let_else_and_parenthesized_wrappers_preserve_guards():
    let_if = node(
        "let_declaration",
        node("identifier", text="user", field="pattern"),
        node(
            "if_expression",
            node("call_expression", node("identifier", text="is_authenticated", field="function"),
                 text="is_authenticated(req)", field="condition"),
            node("block", node("call_expression", node("identifier", text="load_user", field="function"),
                               text="load_user(req)"), field="consequence"),
            node("else_clause", node("block", node(
                "expression_statement", node("return_expression", text="return Err(e)"),
            )), field="alternative"),
            field="value",
        ),
    )
    let_else = node(
        "let_declaration",
        node("tuple_struct_pattern", node("identifier", text="Some", field="type"),
             node("identifier", text="session"), text="Some(session)", field="pattern"),
        node("call_expression", node("identifier", text="lookup_session", field="function"),
             text="lookup_session(user)", field="value"),
        node("block", node("expression_statement", node(
            "parenthesized_expression", node("return_expression", text="return Err(e)"),
        )), field="alternative"),
    )
    paren_if = node(
        "expression_statement",
        node(
            "parenthesized_expression",
            node(
                "if_expression",
                node("binary_expression", text="idx >= max_len", field="condition"),
                node("block", node("return_expression", text="return Err(e)"), field="consequence"),
            ),
        ),
    )
    let_match_try = node(
        "let_declaration",
        node("identifier", text="claims", field="pattern"),
        node(
            "try_expression",
            node(
                "match_expression",
                node("call_expression", node("identifier", text="verify_token", field="function"),
                     text="verify_token(tok)", field="value"),
                node(
                    "match_block",
                    node("match_arm", node("match_pattern", text="Ok(c)", field="pattern"),
                         node("identifier", text="c", field="value")),
                    node("match_arm", node("match_pattern", text="Err(e)", field="pattern"),
                         node("return_expression", text="return Err(e)", field="value")),
                    field="body",
                ),
            ),
            text="match verify_token(tok) { ... }?",
            field="value",
        ),
    )
    tail_match = node(
        "parenthesized_expression",
        node(
            "match_expression",
            node("identifier", text="mode", field="value"),
            node(
                "match_block",
                node("match_arm", node("match_pattern", text="0", field="pattern"),
                     node("call_expression", node("identifier", text="allow", field="function"), field="value")),
                node("match_arm", node("match_pattern", text="_", field="pattern"),
                     node("call_expression", node("identifier", text="deny", field="function"), field="value")),
                field="body",
            ),
        ),
    )
    tree = node(
        "source_file",
        node(
            "function_item",
            node("identifier", text="handle", field="name"),
            node("block", let_if, let_else, paren_if, let_match_try, call("sink"), tail_match, field="body"),
        ),
    )
    fn = cfg.synthesize_file_cfg(tree, language="rust").functions[0]
    assert fn.to_summary()["coverage_status"] == "complete"
    assert not fn.gaps

    sink_id = next(iter(calls(fn, "sink")))
    sink_node = next(n for n in fn.nodes if n.node_id == sink_id)
    for ret_node in [n for n in fn.nodes if n.kind == "return"]:
        assert sink_id not in reachable(fn, ret_node.node_id)

    dom_tuples = [(g.guard_polarity, g.branch_arm, g.early_exit) for g in sink_node.guard_dominators]
    assert dom_tuples == [
        ("auth_or_role_check", "true_branch", True),
        ("null_check", "true_branch", True),
        ("bounds_check", "false_branch", True),
        ("auth_or_role_check", "true_branch", True),
    ]
    assert any(e.edge_kind == "exception_edge" and e.target_node_id == fn.exit_node_id for e in fn.edges)
    all_defs = {d for n in fn.nodes for d in n.defs}
    assert {"user", "session", "claims"} <= all_defs
    assert calls(fn, "allow") and calls(fn, "deny")


def test_rust_wrapped_while_while_let_for_loop_and_unsafe_block_cfg():
    while_stmt = node(
        "expression_statement",
        node(
            "while_expression",
            node("binary_expression", text="idx < limit", field="condition"),
            node(
                "block",
                node(
                    "expression_statement",
                    node(
                        "if_expression",
                        node("try_expression", node("call_expression", node("identifier", text="skip", field="function")),
                             text="skip(idx)?", field="condition"),
                        node("block", node("expression_statement", node("continue_expression", text="continue")),
                             field="consequence"),
                    ),
                ),
                call("work_while"),
                field="body",
            ),
        ),
    )
    while_let_stmt = node(
        "expression_statement",
        node(
            "while_expression",
            node("let_condition", text="let Some(item) = next_item()", field="condition"),
            node(
                "block",
                node(
                    "expression_statement",
                    node(
                        "if_expression",
                        node("call_expression", node("identifier", text="done", field="function"),
                             text="done(item)", field="condition"),
                        node("block", node("expression_statement", node("break_expression", text="break")),
                             field="consequence"),
                    ),
                ),
                call("work_while_let"),
                field="body",
            ),
        ),
    )
    for_stmt = node(
        "expression_statement",
        node(
            "for_expression",
            node("identifier", text="entry", field="pattern"),
            node("identifier", text="items", field="value"),
            node(
                "block",
                node(
                    "expression_statement",
                    node(
                        "if_expression",
                        node("unary_expression", text="!sanitize_html(entry)", field="condition"),
                        node("block", node("continue_expression", text="continue"), field="consequence"),
                    ),
                ),
                call("sink_for"),
                field="body",
            ),
        ),
    )
    unsafe_stmt = node(
        "expression_statement",
        node(
            "unsafe_block",
            node(
                "block",
                node(
                    "expression_statement",
                    node(
                        "if_expression",
                        node("binary_expression", text="ptr == null", field="condition"),
                        node("block", node("return_expression", text="return"), field="consequence"),
                    ),
                ),
                call("deref_ptr"),
            ),
        ),
    )
    tail_if = node(
        "if_expression",
        node("identifier", text="ready", field="condition"),
        node("block", call("finish_ok"), field="consequence"),
        node("else_clause", node("block", call("finish_err")), field="alternative"),
    )
    tree = node(
        "source_file",
        node(
            "function_item",
            node("identifier", text="process_all", field="name"),
            node("block", while_stmt, while_let_stmt, for_stmt, unsafe_stmt, tail_if, field="body"),
        ),
    )
    fn = cfg.synthesize_file_cfg(tree, language="rust").functions[0]
    assert fn.to_summary()["coverage_status"] == "complete"
    assert not fn.gaps

    loops = [n for n in fn.nodes if n.kind == "loop_header"]
    assert len(loops) == 3
    for lp in loops:
        assert any(e.target_node_id == lp.node_id and e.edge_kind == "loop_back" for e in fn.edges)
        assert any(e.source_node_id == lp.node_id and e.edge_kind == "false_branch" for e in fn.edges)

    skip_branch = next(n for n in fn.nodes if n.kind == "branch" and n.guard_expression == "skip(idx)?")
    assert any(
        e.source_node_id == skip_branch.node_id and e.target_node_id == fn.exit_node_id and e.edge_kind == "exception_edge"
        for e in fn.edges
    )

    sink_for = next(n for n in fn.nodes if n.node_id in calls(fn, "sink_for"))
    assert any(
        g.guard_polarity == "sanitization_guard" and g.branch_arm == "false_branch" and g.early_exit
        for g in sink_for.guard_dominators
    )
    for target_call in ("deref_ptr", "finish_ok", "finish_err"):
        target_node = next(n for n in fn.nodes if n.node_id in calls(fn, target_call))
        assert any(
            g.guard_polarity == "null_check" and g.branch_arm == "false_branch" and g.early_exit
            for g in target_node.guard_dominators
        )


@pytest.mark.parametrize(
    "abrupt_origin",
    ["try_return", "except_return", "else_return", "try_raise", "except_raise", "else_raise"],
)
def test_python_try_except_else_finally_routes_all_abrupt_exits_without_fallthrough(abrupt_origin):
    def py_call(name):
        return node("expression_statement", node("call", node("identifier", text=name, field="function")))

    try_stmt_body = (
        node("return_statement", text="return 1")
        if abrupt_origin == "try_return"
        else node("raise_statement", text="raise RuntimeError()")
        if abrupt_origin == "try_raise"
        else py_call("try_work")
    )
    except_body = (
        node("return_statement", text="return 2")
        if abrupt_origin in {"except_return", "try_return", "else_return", "else_raise"}
        else node("raise_statement", text="raise ValueError()")
    )
    else_body = (
        node("return_statement", text="return 3")
        if abrupt_origin in {"else_return", "try_return", "except_return", "try_raise", "except_raise"}
        else node("raise_statement", text="raise KeyError()")
    )

    inner_try = node(
        "try_statement",
        node("block", try_stmt_body, field="body"),
        node("except_clause", node("identifier", text="RuntimeError"), node("block", except_body)),
        node("else_clause", node("block", else_body)),
        node("finally_clause", node("block", py_call("cleanup"))),
    )
    outer = node(
        "try_statement",
        node("block", inner_try, py_call("dead_after_inner"), field="body"),
        node("except_clause", node("block", py_call("outer_except"))),
    )
    tree = node(
        "module",
        node("function_definition", node("identifier", text="run", field="name"), node("block", outer, field="body")),
    )
    fn = cfg.synthesize_file_cfg(tree, language="python").functions[0]
    assert fn.to_summary()["coverage_status"] == "complete"
    cleanup_ids = calls(fn, "cleanup")
    assert cleanup_ids
    assert not calls(fn, "dead_after_inner")

    if abrupt_origin.endswith("_return"):
        target_text = {"try_return": "return 1", "except_return": "return 2", "else_return": "return 3"}[abrupt_origin]
        abrupt_node = next(n for n in fn.nodes if n.kind == "return" and n.statement_text == target_text)
        assert cleanup_ids & reachable(fn, abrupt_node.node_id)
        assert fn.exit_node_id not in reachable(fn, abrupt_node.node_id, cleanup_ids)
    else:
        target_text = {
            "try_raise": "raise RuntimeError()",
            "except_raise": "raise ValueError()",
            "else_raise": "raise KeyError()",
        }[abrupt_origin]
        abrupt_node = next(n for n in fn.nodes if n.kind == "throw" and n.statement_text == target_text)
        if abrupt_origin == "else_raise":
            # Exceptions raised in Python's else: bypass the same try's except_clause and run finally -> outer_except.
            local_catch = next(n for n in fn.nodes if n.kind == "catch_handler" and "RuntimeError" in n.statement_text)
            assert local_catch.node_id not in reachable(fn, abrupt_node.node_id)
        assert cleanup_ids & reachable(fn, abrupt_node.node_id)
        assert calls(fn, "outer_except") & reachable(fn, abrupt_node.node_id)
        assert not (calls(fn, "outer_except") & reachable(fn, abrupt_node.node_id, cleanup_ids))


@pytest.mark.parametrize("lang", ["java", "kotlin", "csharp", "cpp"])
def test_multilang_finally_and_wrapped_throw_expression_abrupt_exits(lang):
    if lang == "java":
        tree = node(
            "program",
            node(
                "method_declaration",
                node("identifier", text="run", field="name"),
                node(
                    "block",
                    node(
                        "synchronized_statement",
                        node("parenthesized_expression", node("identifier", text="lockObj")),
                        node(
                            "block",
                            node(
                                "try_with_resources_statement",
                                node("resource_specification", node("identifier", text="res"), field="resources"),
                                node("block", node("return_statement", text="return 1;"), field="body"),
                                node("catch_clause", node("identifier", text="IOException"),
                                     node("block", node("throw_statement", text="throw err;"), field="body")),
                                node("finally_clause", node("block", node(
                                    "expression_statement",
                                    node("method_invocation", node("identifier", text="cleanup", field="name")),
                                ))),
                            ),
                            call("dead_after"),
                            field="body",
                        ),
                    ),
                    field="body",
                ),
            ),
        )
    elif lang == "kotlin":
        kt_cleanup = node("call_expression", node("simple_identifier", text="cleanup"))
        kt_dead = node("call_expression", node("simple_identifier", text="dead_after"))
        tree = node(
            "source_file",
            node(
                "function_declaration",
                node("simple_identifier", text="run"),
                node(
                    "function_body",
                    node(
                        "statements",
                        node(
                            "try_expression",
                            node("statements", node("jump_expression", text="return 1")),
                            node("catch_block", node("user_type", text="IOException"),
                                 node("statements", node("jump_expression", text="throw err"))),
                            node("finally_block", node("statements", kt_cleanup)),
                        ),
                        kt_dead,
                    ),
                ),
            ),
        )
    elif lang == "csharp":
        cs_cleanup = node(
            "expression_statement",
            node("invocation_expression", node("identifier", text="cleanup", field="function")),
        )
        tree = node(
            "compilation_unit",
            node(
                "method_declaration",
                node("identifier", text="Run", field="name"),
                node(
                    "block",
                    node(
                        "using_statement",
                        node("identifier", text="disp"),
                        node(
                            "block",
                            node(
                                "try_statement",
                                node("block", node("return_statement", text="return 1;"), field="body"),
                                node(
                                    "catch_clause",
                                    node("catch_declaration", node("identifier", text="ArgumentException")),
                                    node("catch_filter_clause", node("identifier", text="ok")),
                                    node(
                                        "block",
                                        node("expression_statement", node("throw_expression", text="throw ex")),
                                        field="body",
                                    ),
                                ),
                                node("finally_clause", node("block", cs_cleanup)),
                            ),
                            call("dead_after"),
                            field="body",
                        ),
                    ),
                    field="body",
                ),
            ),
        )
    else:
        tree = node(
            "translation_unit",
            node(
                "function_definition",
                node("identifier", text="run", field="declarator"),
                node(
                    "compound_statement",
                    node(
                        "try_statement",
                        node(
                            "compound_statement",
                            node("expression_statement", node("throw_expression", text="throw err")),
                            call("dead_in_try"),
                            field="body",
                        ),
                        node(
                            "catch_clause",
                            node("parameter_declaration", node("type_identifier", text="std::exception")),
                            node("compound_statement", node("return_statement", text="return -1;"), field="body"),
                        ),
                    ),
                    call("dead_after"),
                    field="body",
                ),
            ),
        )

    fn = cfg.synthesize_file_cfg(tree, language=lang).functions[0]
    assert fn.to_summary()["coverage_status"] == "complete"
    assert not fn.gaps
    assert not calls(fn, "dead_after")
    assert not calls(fn, "dead_in_try")

    if lang in {"java", "kotlin", "csharp"}:
        cleanup_ids = calls(fn, "cleanup")
        assert cleanup_ids
        ret_node = next(n for n in fn.nodes if n.kind == "return")
        throw_node = next(n for n in fn.nodes if n.kind == "throw")
        for abrupt in (ret_node, throw_node):
            assert cleanup_ids & reachable(fn, abrupt.node_id)
            assert fn.exit_node_id not in reachable(fn, abrupt.node_id, cleanup_ids)
    else:
        throw_node = next(n for n in fn.nodes if n.kind == "throw")
        catch_hdr = next(n for n in fn.nodes if n.kind == "catch_handler")
        assert catch_hdr.node_id in reachable(fn, throw_node.node_id)


def test_nested_loop_and_nested_finally_break_continue_return_and_override():
    inner_body = node(
        "statement_block",
        branch(node("continue_statement", text="continue")),
        branch(node("break_statement", text="break")),
        branch(node("return_statement", text="return 1")),
        call("normal_step"),
        field="body",
    )
    inner_try = node(
        "try_statement",
        inner_body,
        node("finally_clause", block(call("inner_cleanup"))),
    )
    loop_stmt = node(
        "while_statement",
        node("identifier", text="running", field="condition"),
        block(inner_try, call("after_inner_try")),
    )
    outer_try = try_finally(block(loop_stmt, call("in_outer_after_loop")), call("outer_cleanup"))
    fn = lower(outer_try, call("after_outer_try"))
    assert fn.to_summary()["coverage_status"] == "complete"

    loop_hdr = next(n for n in fn.nodes if n.kind == "loop_header")
    cont_node = next(n for n in fn.nodes if n.ast_type == "continue_statement")
    brk_node = next(n for n in fn.nodes if n.ast_type == "break_statement")
    ret_node = next(n for n in fn.nodes if n.ast_type == "return_statement")

    inner_clean = calls(fn, "inner_cleanup")
    outer_clean = calls(fn, "outer_cleanup")
    after_inner = calls(fn, "after_inner_try")
    after_outer = calls(fn, "after_outer_try")

    # continue runs inner_cleanup -> loop_header, never after_inner_try directly
    assert inner_clean & reachable(fn, cont_node.node_id)
    assert loop_hdr.node_id not in reachable(fn, cont_node.node_id, inner_clean)
    assert not (after_inner & reachable(fn, cont_node.node_id, {loop_hdr.node_id}))

    # break runs inner_cleanup -> exits loop -> in_outer_after_loop -> outer_cleanup -> after_outer_try
    assert inner_clean & reachable(fn, brk_node.node_id)
    assert not (after_inner & reachable(fn, brk_node.node_id))
    assert not (outer_clean & reachable(fn, brk_node.node_id, inner_clean))
    assert after_outer & reachable(fn, brk_node.node_id)
    assert not (after_outer & reachable(fn, brk_node.node_id, outer_clean))

    # return runs inner_cleanup -> outer_cleanup -> exit_node, never post-try statements
    assert inner_clean & reachable(fn, ret_node.node_id)
    assert outer_clean & reachable(fn, ret_node.node_id)
    assert not (outer_clean & reachable(fn, ret_node.node_id, inner_clean))
    assert fn.exit_node_id not in reachable(fn, ret_node.node_id, outer_clean)
    assert not (after_inner & reachable(fn, ret_node.node_id))
    assert not (after_outer & reachable(fn, ret_node.node_id))

    # Inner finally overriding throw with return suppresses outer catch while still running outer_cleanup
    override_inner = try_finally(
        node("throw_statement", text="throw inner_err"),
        node("return_statement", text="return 99"),
    )
    override_outer = try_finally(override_inner, call("outer_cleanup"), catch=call("outer_catch"))
    fn_override = lower(override_outer, call("dead_after_override"))
    thrown = next(n for n in fn_override.nodes if n.kind == "throw")
    override_ret_ids = {n.node_id for n in fn_override.nodes if n.kind == "return"}
    override_outer_clean = calls(fn_override, "outer_cleanup")
    reached_from_throw = reachable(fn_override, thrown.node_id)
    assert override_ret_ids & reached_from_throw
    assert not (calls(fn_override, "outer_catch") & reached_from_throw)
    assert override_outer_clean & reached_from_throw
    assert fn_override.exit_node_id not in reachable(fn_override, thrown.node_id, override_outer_clean)
    assert not (calls(fn_override, "dead_after_override") & reached_from_throw)


def test_internal_finally_guard_survives_source_occurrence_intersection_in_sqlite(tmp_path):
    fin_guarded = node(
        "if_statement",
        node("call_expression", node("identifier", text="sanitize_sql", field="function"),
             text="sanitize_sql(x)", field="condition"),
        block(call("sink"), field="consequence"),
    )
    tree = function(
        try_finally(branch(node("return_statement", text="return 1"), call("normal")), fin_guarded),
        call("after"),
    )
    _, _, _ = normalize_tree(tmp_path, tree)
    with sqlite3.connect(tmp_path / "index.sqlite") as db:
        payloads = [json.loads(row[0]) for row in db.execute("SELECT payload_json FROM entities")]
        fn_payload = next(p for p in payloads if "cfg_nodes" in p)
        sinks = [n for n in fn_payload["cfg_nodes"] if "sink" in n["calls"]]
        assert len(sinks) >= 2
        sink_ast_id = sinks[0]["ast_identity"]
        guard_branches = [n for n in fn_payload["cfg_nodes"] if n["guard_expression"] == "sanitize_sql(x)"]
        branch_ast_id = guard_branches[0]["ast_identity"]
        guard_rels = db.execute(
            "SELECT source_id, target_id, payload_json FROM relations WHERE kind='GUARDS'"
        ).fetchall()
    assert any(src == branch_ast_id and dst == sink_ast_id for src, dst, _ in guard_rels)
    flag_branches = [n for n in fn_payload["cfg_nodes"] if n["guard_expression"] == "flag"]
    flag_ast_id = flag_branches[0]["ast_identity"]
    assert not any(src == flag_ast_id and dst == sink_ast_id for src, dst, _ in guard_rels)


def test_do_while_emits_guarded_loop_back_and_exit_edges_and_omits_dead_tail():
    fn = lower(
        node(
            "do_statement",
            block(call("body_work")),
            node("binary_expression", text="attempt < max_retries", field="condition"),
        ),
        call("after_loop"),
    )
    assert fn.to_summary()["coverage_status"] == "complete"
    loop_hdr = next(n for n in fn.nodes if n.kind == "loop_header")
    body_work = next(n for n in fn.nodes if n.node_id in calls(fn, "body_work"))
    after_loop = next(n for n in fn.nodes if n.node_id in calls(fn, "after_loop"))

    assert not body_work.guard_dominators
    assert any(
        e.source_node_id == loop_hdr.node_id
        and e.edge_kind == "loop_back"
        and e.guard_expression == "attempt < max_retries"
        and e.guard_polarity == "bounds_check"
        for e in fn.edges
    )
    assert [(g.branch_node_id, g.branch_arm, g.guard_polarity) for g in after_loop.guard_dominators] == [
        (loop_hdr.node_id, "false_branch", "bounds_check")
    ]

    # Unconditional return inside do-while body never falls through to post-loop dead code
    fn_ret = lower(
        node("do_statement", block(node("return_statement", text="return 0")),
             node("identifier", text="cond", field="condition")),
        call("dead_after_do_return"),
    )
    assert not calls(fn_ret, "dead_after_do_return")


def test_rust_return_and_assignment_control_values_and_ruby_body_ensure():
    assign_match = node(
        "expression_statement",
        node(
            "assignment_expression",
            node("identifier", text="state", field="left"),
            node(
                "match_expression",
                node("call_expression", node("identifier", text="check_auth", field="function"),
                     text="check_auth(req)", field="value"),
                node(
                    "match_block",
                    node("match_arm", node("match_pattern", text="Ok(s)", field="pattern"),
                         node("identifier", text="s", field="value")),
                    node("match_arm", node("match_pattern", text="Err(e)", field="pattern"),
                         node("return_expression", text="return Err(e)", field="value")),
                    field="body",
                ),
                field="right",
            ),
        ),
    )
    ret_if = node(
        "expression_statement",
        node(
            "return_expression",
            node(
                "if_expression",
                node("call_expression", node("identifier", text="is_admin", field="function"),
                     text="is_admin(user)", field="condition"),
                node("block", call("admin_action"), field="consequence"),
                node("else_clause", node("block", call("user_action")), field="alternative"),
            ),
        ),
    )
    rust_tree = node(
        "source_file",
        node(
            "function_item",
            node("identifier", text="dispatch", field="name"),
            node("block", assign_match, ret_if, call("dead_tail"), field="body"),
        ),
    )
    rust_fn = cfg.synthesize_file_cfg(rust_tree, language="rust").functions[0]
    assert rust_fn.to_summary()["coverage_status"] == "complete"
    assert not calls(rust_fn, "dead_tail")
    admin_node = next(n for n in rust_fn.nodes if n.node_id in calls(rust_fn, "admin_action"))
    assert [(g.guard_polarity, g.branch_arm) for g in admin_node.guard_dominators] == [
        ("auth_or_role_check", "true_branch"),
        ("auth_or_role_check", "true_branch"),
    ]

    # Ruby method body_statement with rescue + ensure routes return through ensure
    rb_call = lambda name: node("call", node("identifier", text=name, field="method"))
    ruby_tree = node(
        "program",
        node(
            "method",
            node("identifier", text="process", field="name"),
            node(
                "body_statement",
                node("return", text="return 1"),
                node("rescue", node("exceptions", text="StandardError"), node("then", rb_call("recover"), field="body")),
                node("ensure", rb_call("ensure_cleanup")),
                field="body",
            ),
        ),
    )
    rb_fn = cfg.synthesize_file_cfg(ruby_tree, language="ruby").functions[0]
    assert rb_fn.to_summary()["coverage_status"] == "complete"
    rb_ret = next(n for n in rb_fn.nodes if n.kind == "return")
    rb_clean = calls(rb_fn, "ensure_cleanup")
    assert rb_clean & reachable(rb_fn, rb_ret.node_id)
    assert rb_fn.exit_node_id not in reachable(rb_fn, rb_ret.node_id, rb_clean)


def normalize_tree(tmp_path, tree, *, language="javascript", data=None):
    nodes, source = cfg.flatten_syntax_tree(tree, data)
    digest = hashlib.sha256(source).hexdigest()
    scope = Scope("scope", "component", ".", "source:component", ".", language,
                  ({"path": "source", "sha256": digest, "size_bytes": len(source), "language": language},))
    lock = GrammarLock(language, language, "https://example.invalid/grammar", "a" * 40,
                       "MIT", "grammar.so", "b" * 64)
    output = {"schema": "appsec-review/tree-sitter-container-output/1",
              "scope_id": scope.scope_id, "language": language, "records": [
                  {"path": "source", "sha256": digest, "status": "SUCCEEDED",
                   "bytes": len(source), "nodes": nodes, "root_has_error": False},
              ]}
    artifact, identity, counts = normalize_scope(
        run_root=tmp_path, target_snapshot="snap", scope=scope, grammar=lock, fingerprint="f" * 64,
        container_output=output, producer={"job": "job_tree_sitter_ast"},
        artifact_path=tmp_path / "nodes.jsonl", index_path=tmp_path / "index.sqlite",
        source_bytes={"source": source}, cfg_dir=tmp_path / "cfg",
    )
    return artifact, identity, counts


@pytest.mark.parametrize("failure", ["node_cap", "unsupported", "none"])
def test_normalized_cfg_coverage_gaps_are_independent_of_complete_raw_ast(tmp_path, monkeypatch, failure):
    if failure == "node_cap":
        monkeypatch.setattr(cfg, "MAX_CFG_NODES_PER_FUNCTION", 4)
    tree = function(*(call(f"work{i}") for i in range(4)),
                    node("goto_statement", text="goto done") if failure == "unsupported" else call("last"))
    _, identity, counts = normalize_tree(tmp_path, tree)
    with sqlite3.connect(tmp_path / "index.sqlite") as db:
        coverage = db.execute("SELECT area,status,gap FROM coverage").fetchall()
        payload = next(json.loads(row[0]) for row in db.execute("SELECT payload_json FROM entities")
                       if "cfg_nodes" in json.loads(row[0]))
    assert ("source", "complete", None) in coverage
    cfg_coverage = next(row for row in coverage if row[0].startswith("cfg:"))
    if failure == "none":
        assert not identity.gaps
        assert counts["cfg_partial_functions"] == 0
        assert cfg_coverage[1:] == ("complete", None)
    else:
        assert identity.gaps
        assert cfg_coverage[1] == "partial"
        assert counts["cfg_partial_functions"] == 1
        assert counts["cfg_truncated_functions"] == (failure == "node_cap")
        assert payload["cfg"]["coverage_status"] == "partial"
        assert all(not n["guard_dominators"] for n in payload["cfg_nodes"])
        manifest = json.loads((tmp_path / counts["cfg_artifacts"]["manifest"]["path"]).read_text())
        assert manifest["functions"][0]["gaps"] == payload["cfg"]["gaps"]


def test_contextual_finally_is_not_collapsed_into_false_ast_flow_edges_or_guards(tmp_path):
    tree = function(try_finally(branch(node("return_statement", text="return 1"), call("normal"))), call("after"))
    _, identity, _ = normalize_tree(tmp_path, tree)
    assert any("cfg_ast_context_projection" in gap for gap in identity.gaps)
    with sqlite3.connect(tmp_path / "index.sqlite") as db:
        payloads = [json.loads(row[0]) for row in db.execute("SELECT payload_json FROM entities")]
        function_payload = next(p for p in payloads if "cfg_nodes" in p)
        cleanups = [n for n in function_payload["cfg_nodes"] if "cleanup" in n["calls"]]
        assert len(cleanups) >= 2
        assert len({n["ast_identity"] for n in cleanups}) == 1
        cleanup_identity = cleanups[0]["ast_identity"]
        rows = db.execute("SELECT source_id, target_id FROM relations WHERE kind='flows_to'").fetchall()
        assert not any(cleanup_identity in row for row in rows)
        cleanup_payload = json.loads(db.execute("SELECT payload_json FROM entities WHERE identity=?",
                                               (cleanup_identity,)).fetchone()[0])
    assert "cfg_block_id" not in cleanup_payload
    assert "cfg_guard_dominators" not in cleanup_payload


def test_absent_function_lowering_does_not_claim_complete_cfg_coverage(tmp_path):
    _, _, counts = normalize_tree(tmp_path, node("program", call("top_level")), language="bash")
    assert counts["cfg_functions_built"] == 0
    with sqlite3.connect(tmp_path / "index.sqlite") as db:
        assert not db.execute("SELECT status FROM coverage WHERE area LIKE 'cfg:%'").fetchall()
