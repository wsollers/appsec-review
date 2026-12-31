from __future__ import annotations

from datetime import datetime, timezone
from fractions import Fraction

import pytest

from appsec_review.jobs.job_source_history_analysis import changelog, filters, git, hotspots, lines, signals, symbols, window
from appsec_review.jobs.job_source_history_analysis.settings import FilterRules
from .support import HEAD, PARENT, SOURCE, STAMP, change, header, node, nodes


RULES = FilterRules(("*.generated.*",), ("*.lock",), ("fixtures/**",), ("docs/**",), ("vendor/**",),
                   ("tests/**",), 0.1)


@pytest.mark.parametrize("anchor,months,expected", [
    ("2024-08-31", 6, "2024-02-29"), ("2023-08-31", 6, "2023-02-28"),
    ("2024-02-29", 12, "2023-02-28"), ("2024-01-15", 6, "2023-07-15"),
])
def test_calendar_window(anchor, months, expected):
    stamp = lambda text: int(datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp())
    assert window.window_start(stamp(anchor), months) == stamp(expected)
    with pytest.raises(ValueError, match="at least one month"):
        window.window_start(stamp(anchor), 0)


@pytest.mark.parametrize("anchor,months", [(10 ** 15, 6), (-10 ** 15, 6), (window.EARLIEST, 1), (window.LATEST, 120_000)])
def test_a_window_stays_inside_the_calendar(anchor, months):
    assert window.EARLIEST <= window.window_start(anchor, months) <= window.LATEST
    assert changelog._window_start("0001-01-03", months) == "0001-01-02"


def test_normalization_renames_pseudonyms_anomalies_windows_and_bounds():
    def commit(identity, when, path, old=None):
        return {"commit": identity, "parents": [], "author_time": when, "commit_time": when,
                "author_key": "private@" + identity,
                "files": [{"path": path, "renamed_from": old, "added": 1, "deleted": 0, "binary": False}]}
    commits = [commit(HEAD, STAMP, "new", "old"), commit(PARENT, STAMP + 1, "old"),
               commit("c" * 40, STAMP - 400 * signals.DAY, "old")]
    result = signals.normalize(commits, current_paths=["new"], shallow=[PARENT], window_months=6,
                               max_changes=3, bulk_threshold=0)
    assert [item["change_id"] for item in result["changes"]] == [HEAD, PARENT]
    assert result["changes"][1]["files"][0]["current_path"] == "new"
    assert result["changes"][1]["effective_time"] == STAMP
    assert result["changes"][1]["author"] == "author-0002"
    assert result["changes"][0]["bulk"] is True
    assert result["gaps"] == ["shallow_history"] and result["observations"] == ["timestamp_anomaly:1"]
    assert result["walked_change_count"] == 3 and result["author_count"] == 3
    assert signals.normalize(commits, current_paths=[], shallow=[], window_months=None,
                             max_changes=1, bulk_threshold=5)["gaps"] == ["history_window_truncated"]
    assert signals.normalize([], current_paths=[], shallow=[], window_months=6,
                             max_changes=1, bulk_threshold=5) == {
        "changes": [], "anchor_time": None, "window_start": None, "gaps": [], "observations": [],
        "author_count": 0, "walked_change_count": 0}


def test_a_commit_without_a_date_is_named_and_left_out_but_its_rename_counts():
    def commit(identity, when, path, old=None):
        return {"commit": identity, "parents": [], "author_time": when, "commit_time": when, "author_key": "a",
                "files": [{"path": path, "renamed_from": old, "added": 1, "deleted": 0, "binary": False}]}

    def normalized(*commits):
        return signals.normalize(list(commits), current_paths=["new"], shallow=[], window_months=6, max_changes=99, bulk_threshold=5)

    result = normalized(commit(HEAD, None, "new", "old"), commit(PARENT, STAMP, "old"))
    assert [item["change_id"] for item in result["changes"]] == [PARENT] and result["anchor_time"] == STAMP
    assert result["changes"][0]["files"][0]["current_path"] == "new"
    assert result["gaps"] == [f"commit_date_unreadable:{HEAD}"]
    many = [commit(f"{at:040x}", None, "new") for at in range(25)]
    result = normalized(*many)
    assert result["changes"] == [] and "commit_date_unreadable:5_more_commits" in result["gaps"] and len(result["gaps"]) == 21


@pytest.mark.parametrize(("times", "shallow_at", "expected"), [
    ([STAMP, None], 1, {"shallow_history"}), ([None, None], 1, {"shallow_history"}), ([None, STAMP], 1, {"shallow_history"}),
    ([STAMP, 1, None], 2, set()),  # the window ends before the cut
    ([STAMP, None, STAMP], None, {"history_window_truncated"}), ([None, None, None], None, {"history_window_truncated"})])
def test_a_cut_history_is_named_even_when_the_last_commit_has_no_date(times, shallow_at, expected):
    commits = [{"commit": f"{at:040x}", "parents": [], "author_time": when, "commit_time": when, "author_key": str(at),
                "files": []} for at, when in enumerate(times)]

    def cuts(months):
        result = signals.normalize(
            commits, current_paths=[], shallow=[] if shallow_at is None else [commits[shallow_at]["commit"]],
            window_months=months, max_changes=2 if shallow_at is None else 9, bulk_threshold=5)
        return {gap for gap in result["gaps"] if not gap.startswith("commit_date_unreadable:")}

    assert cuts(6) == expected
    assert "shallow_history" not in cuts(None)


def test_classification_bases_exact_reverts_and_incomplete_messages():
    changes = [change(), change(PARENT), change("c" * 40), change("d" * 40)]
    labels = signals.classify(changes, {
        HEAD: b'Revert "fix"\nThis reverts commit ' + PARENT.encode(),
        PARENT: b"neutral", "c" * 40: b'Revert "unknown"\nfix: security CVE-2024-12345'},
        {PARENT: {"labels": ["security", "bug"]}}, known_commits=[HEAD, PARENT],
        fix_labels=["BUG"], security_labels=["SECURITY"], formatting_tolerance=0.1,
        incomplete_messages=["c" * 40])
    assert labels[HEAD]["reverts"] == PARENT and labels[HEAD]["revert"] == "exact"
    assert labels[PARENT]["reverted_by"] == HEAD
    assert labels[PARENT]["fix"] == labels[PARENT]["security_fix"] == "github_label"
    assert labels["c" * 40]["revert"] == "heuristic" and labels["c" * 40]["message_complete"] is False
    assert labels["c" * 40]["security_references"] == ["CVE-2024-12345"]
    assert labels["d" * 40]["fix"] is None and labels["d" * 40]["message_complete"] is False
    assert signals.classify_text("neutral", "security CWE-79") == {
        "fix": "heuristic", "security_fix": "heuristic", "security_references": ["CWE-79"]}


def test_rename_reused_destination_does_not_inherit_previous_occupant():
    raw = (header() + b"0\t0\t\0a.py\0b.py\0"
           + header(PARENT, STAMP - 1) + b"0\t9\tb.py\0"
           + header("c" * 40, STAMP - 2) + b"2\t0\ta.py\0" + b"9\t0\tb.py\0")
    normalized = signals.normalize(
        git.parse_log(raw), current_paths=["b.py"], shallow=[], window_months=6, max_changes=10, bulk_threshold=10)
    changes = normalized["changes"]
    assert [[item["current_path"] for item in change["files"]] for change in changes] == [
        ["b.py"], [None], ["b.py", None]]
    metrics = signals.compute_signals(
        changes, {}, {}, eligible={"b.py": {"line_count": 2}}, roots=[(".", "component")],
        anchor_time=STAMP, window_months=6, half_life_days=90, minor_author_share=0.05,
        fix_interval_days=30, filters=RULES)
    assert metrics["files"]["b.py"]["churn_lines"] == 2
    assert metrics["files"]["b.py"]["change_count"] == 2
    assert metrics["components"]["component"]["churn_lines"] == 2


@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
def test_rename_alias_transitions_use_one_commit_snapshot(reverse):
    renames = [b"0\t0\t\0a.py\0b.py\0", b"0\t0\t\0b.py\0c.py\0"]
    if reverse:
        renames.reverse()
    raw = header() + b"".join(renames) + header(PARENT, STAMP - 1) + b"2\t0\ta.py\0" + b"9\t0\tb.py\0"
    normalized = signals.normalize(
        git.parse_log(raw), current_paths=["b.py", "c.py"], shallow=[], window_months=6,
        max_changes=10, bulk_threshold=10)
    assert {item["path"]: item["current_path"] for item in normalized["changes"][0]["files"]} == {
        "b.py": "b.py", "c.py": "c.py"}
    assert {item["path"]: item["current_path"] for item in normalized["changes"][1]["files"]} == {
        "a.py": "b.py", "b.py": "c.py"}


@pytest.mark.parametrize("path,pattern,expected", [
    ("a/b/x.py", "*.py", True), ("a/x.py", "a/?.py", True), ("a/b/x.py", "a/*.py", False),
    ("a/b/x.py", "a/**", True), ("x.py", "**/x.py", True), ("a/b/x.py", "a/**/x.py", True),
])
def test_glob_segments(path, pattern, expected):
    assert filters.matches(path, pattern) is expected


def test_exclusions_and_formatting_preserve_precedence_and_zero_churn():
    assert filters.path_exclusion("a.generated.lock", RULES) == {
        "category": "generated", "pattern": "*.generated.*", "rules": filters.FILTER_IDENTITY}
    assert filters.path_exclusion("src/a.py", RULES) is None
    assert filters.is_test_path("tests/a.py", RULES) and not filters.is_test_path("src/a.py", RULES)
    assert filters.formatting_change("style: format", [{"added": 10, "deleted": 9}], 0.1)
    assert not filters.formatting_change("style: format", [{"added": 10, "deleted": 8}], 0.1)
    assert not filters.formatting_change("style: format", [], 0.1)
    assert not filters.formatting_change("feature", [{"added": 10, "deleted": 10}], 0.1)


def test_file_component_metrics_exclusions_and_entropy():
    changes = [change(), change(PARENT, STAMP - signals.DAY, added=3, deleted=0, author="author-0002"),
               change("c" * 40, bulk=True), change("d" * 40)]
    changes[0]["files"] += [
        {"path": path, "current_path": path, "added": 2, "deleted": 0}
        for path in ("tests/a.py", "a.lock", "empty", "orphan")]
    changes[0]["files"].append({"path": "gone", "current_path": None, "added": 100, "deleted": 0})
    eligible = {path: {"line_count": 0 if path == "empty" else 2}
                for path in ("a.py", "tests/a.py", "a.lock", "empty", "orphan")}
    classes = {HEAD: {"fix": True, "security_fix": True, "revert": True},
               PARENT: {"fix": True}, "d" * 40: {"formatting": True}}
    result = signals.compute_signals(changes, classes, {HEAD: {"review_bypass": True}}, eligible=eligible,
                                     roots=[(".", "c")], anchor_time=STAMP, window_months=6, half_life_days=1,
                                     minor_author_share=0.6, fix_interval_days=30, filters=RULES)
    file = result["files"]["a.py"]
    assert (file["churn_lines"], file["change_count"], file["relative_churn"]) == (5, 2, 2.5)
    assert file["recency_weighted_churn"] == 3.5 and file["author_entropy"] == 1
    assert file["minor_author_count"] == 2 and file["top_author_share"] == 0.5
    assert file["repeat_fix_count"] == 1 and file["retouch_interval_median_days"] == 1
    assert file["review_bypass_count"] == file["review_bypass_unresolved_count"] == 1
    assert file["bulk_change_count"] == file["formatting_change_count"] == 1
    assert file["test_touch_share"] == 0.5 and result["files"]["tests/a.py"]["test_touch_share"] is None
    assert result["files"]["empty"]["rank_eligibility"] == "zero_size"
    assert result["files"]["a.lock"]["rank_eligibility"] == "excluded:lockfile"
    assert result["components"]["c"]["change_count"] == 2
    assert result["components"]["c"]["production_to_test_churn_ratio"] == 4.5
    assert signals.entropy([]) == 0 and signals.entropy([1, 1, 2]) == 1.5
    assert signals.component_roots([{"component_id": "root"}, {"root": "a/b", "component_id": "deep"}]) == [
        ("a/b", "deep"), (".", "root")]


def test_co_change_support_tie_breaks_exclusions_and_unknown_ownership():
    pair = change()
    pair["files"] += [{"current_path": "b.py"}, {"current_path": "c.py"}, {"current_path": None}]
    changes = [pair, {**pair, "change_id": PARENT}, {**pair, "bulk": True},
               {**pair, "change_id": "format"}]
    result = signals.co_change(changes, {"format": {"formatting": True}}, eligible=["a.py", "b.py", "c.py"],
                                roots=[("a.py", "a"), ("b.py", "b")], top_k=1, min_support=2)
    assert result["a.py"] == [{"path": "b.py", "support": 2, "confidence": 1.0, "cross_component": True}]
    assert result["c.py"][0]["cross_component"] is None
    assert signals.co_change([pair], {}, eligible=["a.py", "b.py"], roots=[], top_k=2, min_support=2) == {}


def test_hunks_mapping_chains_attribution_and_binary_gaps():
    raw = f"\x01{HEAD}\n@@ -3 +3,0 @@\nBinary files a and b differ\n\x01{PARENT}\n@@ -0,0 +1,2 @@\n".encode()
    parsed = lines.parse_file_history(raw)
    assert parsed == [{"commit": HEAD, "hunks": [[3, 1, 3, 0]], "binary": True},
                      {"commit": PARENT, "hunks": [[0, 0, 1, 2]], "binary": False}]
    for data, message in [(b"orphan", "does not begin"), (f"\x01{HEAD}\n@@ -oops".encode(), "malformed")]:
        with pytest.raises(ValueError, match=message):
            lines.parse_file_history(data)
    assert lines.old_regions([[0, 0, 1, 2]]) == [(1, 1)]
    assert lines.map_span((3, 5), [[2, 2, 2, 1]]) == (2, 4)
    assert lines.map_forward((5, 5), [[[2, 0, 3, 2]], [[1, 1, 1, 0]]]) == (6, 6)
    history = lines.FileLines(parsed, 10)
    assert history.hunks("missing") is None and history.hunks(HEAD) is None
    assert history.chain(PARENT) is None and history.chain(HEAD, PARENT) is None
    assert history.chain("missing") is None
    parsed[0]["binary"] = False
    attributed, gaps = lines.attribute([{"change_id": HEAD}, {"change_id": "missing"}], history,
                                      [{"symbol_id": "f", "own_lines": [[1, 5]]}])
    assert attributed == {"f": [{"change_id": HEAD, "added": 0, "deleted": 1}]} and gaps == ["missing"]
    assert lines.FileLines(parsed, 0).snapshot_regions(HEAD)[0][0] == (1, 1)


@pytest.mark.parametrize("kind", ["overlap", "same-symbol", "distinct", "no-lines", "no-symbols", "incomplete", "late"])
def test_fix_on_fix_distinguishes_proof_absence_and_unavailable(kind):
    later_line = 3 if kind == "overlap" else 8
    history = lines.FileLines([
        {"commit": HEAD, "hunks": [[later_line, 1, later_line, 1]], "binary": False},
        {"commit": PARENT, "hunks": [[3, 1, 3, 1]], "binary": kind == "incomplete"}], 20)
    changes = [{"change_id": HEAD, "effective_time": (31 if kind == "late" else 2) * signals.DAY, "fix": True},
               {"change_id": PARENT, "effective_time": 0, "fix": True}]
    result = lines.fix_on_fix(
        changes, lines=None if kind == "no-lines" else history, lines_reason="line_history_bound_reached",
        symbols=None if kind == "no-symbols" else [{"symbol_id": "f", "own_lines": [[1, 5 if kind == "distinct" else 10]]}],
        symbols_reason="symbol_language_unsupported", interval_days=30)
    if kind in {"overlap", "same-symbol"}:
        assert result["count"] == 1 and result["status"] == "complete"
        assert result["events"][0]["basis"] == ("line_overlap" if kind == "overlap" else "same_function")
        assert result["events"][0]["earlier_change"] == PARENT and result["events"][0]["later_change"] == HEAD
    elif kind in {"distinct", "late"}:
        assert result["count"] == 0 and result["status"] == "complete"
        assert result["candidate_pair_count"] == (0 if kind == "late" else 1)
    else:
        assert result["count"] is None and result["status"] == "unavailable"
        assert result["undetermined"] == [{
            "earlier_change": PARENT, "later_change": HEAD, "interval_days": 2.0,
            "reason": {"no-lines": "line_history_bound_reached", "no-symbols": "symbol_language_unsupported",
                       "incomplete": "line_history_incomplete"}[kind]}]


def test_sii_normalization_missing_metrics_ties_and_tiers():
    weights = dict.fromkeys(("relative_churn", "revision_frequency", "author_entropy", "complexity"), 1)
    population = {f"x{i:02}": {"relative_churn": i, "revision_frequency": i, "author_entropy": 1,
                              "complexity": i, "churn_lines": i, "change_count": i} for i in range(20)}
    population["missing"] = dict.fromkeys(weights)
    score = lambda values: hotspots.score(values, weights=weights, tier_1_share=Fraction(1, 20),
                                           tier_2_share=Fraction(3, 20))
    result = score(population)
    assert result == score(dict(reversed(list(population.items()))))
    assert result["ranked"][0]["key"] == "x19" and result["ranked"][0]["score"] == 75
    assert result["constant_metrics"] == ["author_entropy"]
    assert result["ranked"][-1]["key"] == "x00"
    missing = next(item for item in result["ranked"] if item["key"] == "missing")
    assert missing["weight_coverage"] == 0 and missing["missing_inputs"] == list(weights)
    assert result["tiers"]["tier_1_last_rank"] == 2 and result["tiers"]["tier_2_last_rank"] == 5
    assert score({})["ranked"] == [] and hotspots.tier_bounds(0, Fraction(1, 20), Fraction(3, 20)) == (0, 0)


def test_symbol_extraction_exact_spans_complexity_and_named_gaps():
    record = {"nodes": [*nodes(), node((0, 1), "if_statement", row=1),
                         node((0, 1, 0), "and", named=False, row=1)]}
    result = symbols.extract(record, SOURCE, "Python", "a.py")
    symbol = result["symbols"][0]
    assert symbol["symbol_id"] == "a.py::f" and symbol["own_lines"] == [(1, 2)]
    assert (symbol["cyclomatic_complexity"], symbol["cognitive_complexity"]) == (3, 2)
    assert result["file_complexity"] == {"cyclomatic": 3, "cognitive": 2, "function_count": 1, "gaps": []}
    record.update({"truncated": True, "root_has_error": True})
    record["nodes"].append(node((0, 2), "ERROR", error=True))
    result = symbols.extract(record, SOURCE, "Python", "a.py")
    assert result["status"] == "partial"
    assert result["gaps"] == ["node_limit_reached", "parse_errors_in_span", "parse_errors_present"]
    assert symbols.extract({"nodes": []}, b"", "C", "a.c") == {
        "status": "unavailable", "language": "C", "symbols": [], "gaps": ["no_syntax_tree"], "file_complexity": None}
    assert symbols.tree_sitter_language(None, "a.tsx") is None
    assert symbols.tree_sitter_language("TypeScript", "a.tsx") == "TSX"
    assert symbols.tree_sitter_language("Swift", "a.swift") is None
    assert symbols.tree_sitter_language("Python", "a.py") == "Python"


def test_nested_anonymous_duplicate_symbols_and_preprocessor_complexity():
    record = {"nodes": [node((), "translation_unit"), node((0,), "function_definition"),
                        node((0, 0), "identifier", 4, 5, field="name", end_row=0),
                        node((0, 1), "preproc_if"), node((0, 2), "compound_statement"),
                        node((0, 2, 0), "lambda_expression", row=1),
                        node((0, 2, 0, 0), "if_statement", row=1), node((1,), "function_definition"),
                        node((1, 0), "identifier", 4, 5, field="name", end_row=0),
                        node((1, 1), "case_statement"), node((1, 1, 0), "default", named=False),
                        node((1, 2), "goto_statement")]}
    result = symbols.extract(record, SOURCE, "C", "a.c")
    by_id = {item["symbol_id"]: item for item in result["symbols"]}
    assert set(by_id) == {"a.c::f", "a.c::f.<anonymous:2>", "a.c::f#2"}
    assert by_id["a.c::f"]["own_lines"] == [(1, 1)]
    assert by_id["a.c::f#2"]["cyclomatic_complexity"] == 1
    assert by_id["a.c::f#2"]["cognitive_complexity"] == 1
    assert result["gaps"] == ["preprocessor_branches_not_counted"]


def test_cmake_non_code_preserved_while_editorconfig_and_prose_txt_excluded():
    txt_rules = signals.FilterRules(
        generated=(), lockfile=(), fixture=(), documentation=("*.md", "*.txt"),
        vendored=(), test=(), formatting_balance_tolerance=0.1,
    )
    assert filters.path_exclusion("CMakeLists.txt", txt_rules) is None
    assert filters.path_exclusion("sub/CMakeLists.txt", txt_rules) is None
    assert filters.path_exclusion("requirements-dev.txt", txt_rules) is None
    assert filters.path_exclusion("notes.txt", txt_rules) == {
        "category": "documentation", "pattern": "*.txt", "rules": filters.FILTER_IDENTITY}
    assert filters.path_exclusion(".editorconfig", txt_rules) == {
        "category": "tooling", "pattern": ".editorconfig", "rules": filters.FILTER_IDENTITY}

    commit = change()
    commit["files"] = [
        {"path": p, "current_path": p, "added": 4, "deleted": 1}
        for p in ("CMakeLists.txt", "config/settings.ini", ".editorconfig", "src/main.cpp")
    ]
    eligible = {
        "CMakeLists.txt": {"line_count": 40, "language": None},
        "config/settings.ini": {"line_count": 12, "language": None},
        ".editorconfig": {"line_count": 10, "language": None},
        "src/main.cpp": {"line_count": 50, "language": "C++"},
    }
    computed = signals.compute_signals(
        [commit], {HEAD: {}}, {}, eligible=eligible, roots=[(".", "root")],
        anchor_time=STAMP, window_months=6, half_life_days=1,
        minor_author_share=0.6, fix_interval_days=30, filters=txt_rules,
    )
    assert computed["files"]["CMakeLists.txt"]["exclusion"] is None
    assert computed["files"]["CMakeLists.txt"]["rank_eligibility"] == "eligible"
    assert computed["files"]["config/settings.ini"]["rank_eligibility"] == "non_code"
    assert computed["files"]["CMakeLists.txt"]["change_count"] == 1
    assert computed["files"][".editorconfig"]["rank_eligibility"] == "excluded:tooling"
    assert computed["files"]["src/main.cpp"]["rank_eligibility"] == "eligible"


def test_security_relevant_build_asm_and_template_headers_are_sii_eligible() -> None:
    assert signals.SCORING_IDENTITY == "appsec-review/history-normalizer/4"
    sii_paths = (
        "Dockerfile",
        "deploy/Containerfile",
        "Makefile",
        "CMakeLists.txt",
        "arch/x86/entry.S",
        "arch/x86/boot.s",
        "crypto/aes_ni.asm",
        "include/detail/parser.ipp",
        "include/math/vec.inl",
        "include/containers/ring.tpp",
        "macos/keychain.mm",
        "macos/bridge.m",
    )
    commit = change()
    commit["files"] = [
        {"path": p, "current_path": p, "added": 6, "deleted": 2}
        for p in (*sii_paths, "config/defaults.ini")
    ]
    eligible = {p: {"line_count": 30, "language": None} for p in (*sii_paths, "config/defaults.ini")}
    computed = signals.compute_signals(
        [commit], {HEAD: {}}, {}, eligible=eligible, roots=[(".", "root")],
        anchor_time=STAMP, window_months=6, half_life_days=1,
        minor_author_share=0.6, fix_interval_days=30,
        filters=signals.FilterRules(
            generated=(), lockfile=(), fixture=(), documentation=("*.md", "*.txt"),
            vendored=(), test=(), formatting_balance_tolerance=0.1,
        ),
    )
    for path in sii_paths:
        assert computed["files"][path]["rank_eligibility"] == "eligible", path
    assert computed["files"]["config/defaults.ini"]["rank_eligibility"] == "non_code"


def _dual_mode_header_cst(
    *, use_if_defined: bool = False, include_inline_fn: bool = True,
    negated: bool = False, extra_error: bool = False,
) -> tuple[bytes, dict]:
    open_guard = (
        b"#if !defined(__cplusplus)" if (use_if_defined and negated)
        else b"#if defined(__cplusplus)" if use_if_defined
        else b"#ifndef __cplusplus" if negated
        else b"#ifdef __cplusplus"
    )
    fn_line = b"static inline int clamp_nonneg(int v) { if (v < 0) return 0; return v; }"
    decl_line = b"void frame_reset(struct frame *f);"
    body_lines = ([fn_line, decl_line] if include_inline_fn else [decl_line])
    lines = [b"#pragma once", open_guard, b'extern "C" {', b"#endif", *body_lines, open_guard, b"}", b"#endif", b""]
    source = b"\n".join(lines)

    offsets = [0]
    for line in lines[:-1]:
        offsets.append(offsets[-1] + len(line) + 1)

    def span(line_no: int, col: int, length: int) -> tuple[int, int, int, int]:
        start = offsets[line_no - 1] + col
        return start, start + length, line_no - 1, line_no - 1

    def guard_nodes(prefix: tuple[int, ...], line_no: int, *, closing_missing: bool) -> list[dict]:
        items: list[dict] = []
        end_line = line_no if closing_missing else len(lines) - 1
        items.append({
            "ordinal_path": list(prefix), "type": "preproc_if" if use_if_defined else "preproc_ifdef",
            "field": None, "named": True, "error": False, "missing": False, "has_error": True,
            "start_byte": offsets[line_no - 1], "end_byte": offsets[end_line - 1] + (0 if closing_missing else 6),
            "start_point": [line_no - 1, 0], "end_point": [end_line - 1, 0 if closing_missing else 6],
        })
        if use_if_defined:
            s, e, r0, r1 = span(line_no, 0, 3)
            items.append(node((*prefix, 0), "#if", s, e, named=False, row=r0, end_row=r1))
            cond_col = 4
            cond_len = len(open_guard) - cond_col
            cs, ce, _, _ = span(line_no, cond_col, cond_len)
            items.append(node((*prefix, 1), "unary_expression" if negated else "preproc_defined",
                              cs, ce, field="condition", row=r0, end_row=r1))
            if negated:
                bs, be, _, _ = span(line_no, cond_col, 1)
                items.append(node((*prefix, 1, 0), "!", bs, be, named=False, row=r0, end_row=r1))
                id_col = open_guard.index(b"__cplusplus")
                is_, ie, _, _ = span(line_no, id_col, len(b"__cplusplus"))
                items.append(node((*prefix, 1, 1), "identifier", is_, ie, row=r0, end_row=r1))
            else:
                id_col = open_guard.index(b"__cplusplus")
                is_, ie, _, _ = span(line_no, id_col, len(b"__cplusplus"))
                items.append(node((*prefix, 1, 0), "identifier", is_, ie, row=r0, end_row=r1))
        else:
            tok = "#ifndef" if negated else "#ifdef"
            s, e, r0, r1 = span(line_no, 0, len(tok))
            items.append(node((*prefix, 0), tok, s, e, named=False, row=r0, end_row=r1))
            id_col = open_guard.index(b"__cplusplus")
            is_, ie, _, _ = span(line_no, id_col, len(b"__cplusplus"))
            items.append(node((*prefix, 1), "identifier", is_, ie, field="name", row=r0, end_row=r1))
        if closing_missing:
            ms = offsets[line_no - 1] + len(open_guard)
            items.append(node((*prefix, 2), "#endif", ms, ms, named=False, row=line_no - 1, end_row=line_no - 1,
                              missing=True, has_error=True))
        return items

    close_guard_line = 5 + len(body_lines)
    brace_close_line = close_guard_line + 1
    outer_endif_line = brace_close_line + 1

    cst: list[dict] = [
        node((), "translation_unit", 0, len(source), row=0, end_row=len(lines) - 1, has_error=True),
        node((0,), "preproc_call", 0, offsets[1], row=0, end_row=1),
        *guard_nodes((1,), 2, closing_missing=False),
    ]
    # linkage_specification at (1, 2)
    ls_start, ls_end = offsets[2], offsets[brace_close_line - 1] + 1
    cst.append(node((1, 2), "linkage_specification", ls_start, ls_end, row=2, end_row=brace_close_line - 1, has_error=True))
    ex_s, ex_e, _, _ = span(3, 0, 6)
    cst.append(node((1, 2, 0), "extern", ex_s, ex_e, named=False, row=2, end_row=2))
    sp_s, sp_e, _, _ = span(3, 7, 3)
    cst.append(node((1, 2, 1), "string_literal", sp_s, sp_e, field="value", row=2, end_row=2))
    dl_start = offsets[2] + 11
    cst.append(node((1, 2, 2), "declaration_list", dl_start, ls_end, field="body", row=2, end_row=brace_close_line - 1,
                    has_error=True))
    cst.append(node((1, 2, 2, 0), "{", dl_start, dl_start + 1, named=False, row=2, end_row=2))
    # opening #endif parsed as preproc_call inside declaration_list
    cst.append(node((1, 2, 2, 1), "preproc_call", offsets[3], offsets[4], row=3, end_row=4))
    ed_s, ed_e, _, _ = span(4, 0, 6)
    cst.append(node((1, 2, 2, 1, 0), "preproc_directive", ed_s, ed_e, field="directive", row=3, end_row=3))

    idx = 2
    if include_inline_fn:
        fn_s, fn_e, r0, r1 = span(5, 0, len(fn_line))
        name_col = fn_line.index(b"clamp_nonneg")
        ns, ne, _, _ = span(5, name_col, len(b"clamp_nonneg"))
        if_col = fn_line.index(b"if (v < 0)")
        ifs, ife, _, _ = span(5, if_col, len(b"if (v < 0) return 0;"))
        cst.extend([
            node((1, 2, 2, idx), "function_definition", fn_s, fn_e, row=r0, end_row=r1),
            node((1, 2, 2, idx, 0), "function_declarator", ns, ns + 19, field="declarator", row=r0, end_row=r1),
            node((1, 2, 2, idx, 0, 0), "identifier", ns, ne, field="declarator", row=r0, end_row=r1),
            node((1, 2, 2, idx, 1), "compound_statement", ifs - 2, fn_e, field="body", row=r0, end_row=r1),
            node((1, 2, 2, idx, 1, 0), "if_statement", ifs, ife, row=r0, end_row=r1),
        ])
        idx += 1

    decl_lineno = 6 if include_inline_fn else 5
    ds, de, dr0, dr1 = span(decl_lineno, 0, len(decl_line))
    cst.append(node((1, 2, 2, idx), "declaration", ds, de, row=dr0, end_row=dr1))
    idx += 1

    if extra_error:
        cst.append(node((1, 2, 2, idx), "ERROR", ds, de, row=dr0, end_row=dr1, error=True, has_error=True))
        idx += 1

    cst.extend(guard_nodes((1, 2, 2, idx), close_guard_line, closing_missing=True))
    idx += 1
    bc_s, bc_e, br0, br1 = span(brace_close_line, 0, 1)
    cst.append(node((1, 2, 2, idx), "}", bc_s, bc_e, named=False, row=br0, end_row=br1))
    oe_s, oe_e, or0, or1 = span(outer_endif_line, 0, 6)
    cst.append(node((1, 3), "#endif", oe_s, oe_e, named=False, row=or0, end_row=or1))
    return source, {"root_has_error": True, "truncated": False, "status": "SUCCEEDED", "nodes": cst}


@pytest.mark.parametrize("use_if_defined", [False, True], ids=["ifdef-cplusplus", "if-defined-cplusplus"])
def test_dual_mode_extern_c_header_extracts_cleanly_without_parse_error_gaps(use_if_defined: bool) -> None:
    source, record = _dual_mode_header_cst(use_if_defined=use_if_defined, include_inline_fn=True)
    result = symbols.extract(record, source, "C/C++", "src/util.h")
    assert result["status"] == "complete"
    assert result["gaps"] == []
    assert result["file_complexity"] == {"cyclomatic": 2, "cognitive": 1, "function_count": 1, "gaps": []}
    assert len(result["symbols"]) == 1
    sym = result["symbols"][0]
    assert sym["symbol_id"] == "src/util.h::clamp_nonneg"
    assert sym["name"] == "clamp_nonneg"
    assert (sym["start_line"], sym["end_line"], sym["own_lines"]) == (5, 5, [(5, 5)])
    assert (sym["cyclomatic_complexity"], sym["cognitive_complexity"], sym["complexity_gaps"]) == (2, 1, [])

    proto_source, proto_record = _dual_mode_header_cst(use_if_defined=use_if_defined, include_inline_fn=False)
    proto_result = symbols.extract(proto_record, proto_source, "C/C++", "src/util.h")
    assert proto_result == {
        "status": "complete",
        "language": "C/C++",
        "symbols": [],
        "gaps": [],
        "file_complexity": {"cyclomatic": 0, "cognitive": 0, "function_count": 0, "gaps": []},
    }


def test_plain_c_header_continues_to_extract_cleanly() -> None:
    source = b"#pragma once\nstatic inline int ident(int x) { return x; }\nvoid reset(void);\n"
    fn_start = source.index(b"static")
    fn_end = source.index(b"void reset") - 1
    id_start = source.index(b"ident")
    record = {
        "root_has_error": False,
        "truncated": False,
        "status": "SUCCEEDED",
        "nodes": [
            node((), "translation_unit", 0, len(source), row=0, end_row=3),
            node((0,), "preproc_call", 0, fn_start, row=0, end_row=1),
            node((1,), "function_definition", fn_start, fn_end, row=1, end_row=1),
            node((1, 0), "function_declarator", id_start, id_start + 12, field="declarator", row=1, end_row=1),
            node((1, 0, 0), "identifier", id_start, id_start + 5, field="declarator", row=1, end_row=1),
            node((2,), "declaration", fn_end + 1, len(source) - 1, row=2, end_row=2),
        ],
    }
    result = symbols.extract(record, source, "C", "src/plain.h")
    assert result["status"] == "complete"
    assert result["gaps"] == []
    assert [item["symbol_id"] for item in result["symbols"]] == ["src/plain.h::ident"]
    assert result["file_complexity"] == {"cyclomatic": 1, "cognitive": 0, "function_count": 1, "gaps": []}


@pytest.mark.parametrize("defect", ["syntax_error_inside", "ifndef_guard", "negated_if_defined", "truncated"])
def test_malformed_header_still_reports_parse_errors_present(defect: str) -> None:
    source, record = _dual_mode_header_cst(
        use_if_defined=(defect == "negated_if_defined"),
        negated=defect in {"ifndef_guard", "negated_if_defined"},
        extra_error=(defect == "syntax_error_inside"),
    )
    if defect == "truncated":
        record["truncated"] = True
        record["status"] = "PARTIAL"
    result = symbols.extract(record, source, "C/C++", "src/broken.h")
    assert result["status"] == "partial"
    assert "parse_errors_present" in result["gaps"]
    assert "parse_errors_in_span" in result["file_complexity"]["gaps"]
    if defect == "truncated":
        assert "node_limit_reached" in result["gaps"]
