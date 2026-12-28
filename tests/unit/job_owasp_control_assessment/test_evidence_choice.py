"""Which code a component's controls get to see, and what the bounded index scan still finds."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace

import pytest

from appsec_review.owasp_workbench import evidence
from appsec_review.owasp_workbench.engine import classification_gaps
from appsec_review.owasp_workbench.evidence import component_evidence
from appsec_review.owasp_workbench.obligations import PROCEDURES, instantiate
from tests.unit.job_owasp_control_assessment.test_subject_acceptance import SQL

RULES = {rule.control: rule for rule in PROCEDURES if rule.recognizer.startswith("python_")}
SQL_RULE = PROCEDURES[0]
PASSWORD_RULE = next(rule for rule in RULES.values() if "password" in rule.recognizer)
RARE = "def validate_password(password):\n    return len(password) >= 6\n"


def functions(*names):
    return "\n\n".join(f"def {name}(cursor, name):\n    return cursor.execute('SELECT id FROM t', (name,))"
                       for name in names) + "\n"


def coverage(rule, items, omitted):
    control = {"family": rule.family, "version": rule.version, "id": rule.control}
    row = {"row_id": "row", "control_identity": f"{rule.family}:{rule.version}:{rule.control}",
           "component_id": "api", "run_id": "unit-run", "target_id": "target-sha256:" + "1" * 64,
           "evidence_mode": "static_source"}
    obligations = instantiate(control, row, items, max_subjects=8, omitted_by_kind=omitted)
    return (sum(bool(item.get("supported")) for item in obligations),
            sum(item.get("omitted_subject_count", 0) for item in obligations))


def test_a_rare_control_gets_code_beside_a_kind_that_matches_more_files_than_there_are_places(accepted, settings):
    sources = {f"m{number:03d}.py": SQL for number in range(250)}
    sources["z.py"] = functions("first", "second") + "\n\n" + RARE
    boundary = accepted(sources)
    omitted: dict[str, int] = {}
    items, _ = component_evidence(boundary.resolver, "api", boundary.files,
                                  replace(settings, max_evidence_per_component=240), omitted_by_kind=omitted)
    assert len(items) == 240
    assert [item["source_subject"]["name"] for item in items
            if item["reference"]["locator"]["path"] == "z.py"] == ["validate_password"]
    assert coverage(PASSWORD_RULE, items, omitted) == (1, 0)
    # 252 matching functions, 239 have a place and eight of those become obligations.
    assert coverage(SQL_RULE, items, omitted) == (8, 252 - 8)


def record(boundary, identity, kind, lines, *, path="app.py", index="analysis", shard="default"):
    source = next(row for row in boundary.rows if row["kind"] == "source_file" and row["location"]["path"] == path)
    return {**deepcopy(source), "identity": identity, "kind": kind, "index": index, "shard_id": shard,
            "location": {**source["location"], "start_line": lines[0], "end_line": lines[1]}}


def test_only_risk_records_put_a_function_first_when_every_function_has_a_symbol(accepted, settings):
    names = [f"f{number}" for number in range(6)]
    boundary = accepted({"app.py": functions(*names)}, hints=[("app.py", 14, 14)])
    boundary.rows.extend(record(boundary, f"symbol-{number}", "symbol", (3 * number + 1, 3 * number + 2))
                         for number in range(6))
    items, _ = component_evidence(boundary.resolver, "api", boundary.files,
                                  replace(settings, max_evidence_per_component=1))
    assert [item["source_subject"]["name"] for item in items] == ["f4"]


def test_unusable_records_of_one_shard_do_not_use_up_the_scan(accepted, settings):
    shards = [{"name": "analysis", "shard_id": "alternate", "sha256": "4" * 64,
               "producer": {"job": "job_target_catalog"}}]
    boundary = accepted({"app.py": functions(*(f"f{number}" for number in range(6)))},
                        hints=[("app.py", 17, 17)], extra_shards=shards)
    crowd = [record(boundary, f"node-{number}", "ast_node", (1, 2), shard="alternate") for number in range(400)]
    for row in crowd:
        row["location"]["ambiguous"] = True
    boundary.rows.extend(crowd)
    items, gaps = component_evidence(boundary.resolver, "api", boundary.files, replace(
        settings, max_evidence_per_component=1, max_discovery_files=20))
    assert [item["source_subject"]["name"] for item in items] == ["f5"]
    assert not any("ambiguous" in gap or "scan cap" in gap for gap in gaps)


def test_a_scan_that_is_cut_reads_every_shard_and_names_what_it_left(accepted, settings):
    shards = [{"name": "analysis", "shard_id": "alternate", "sha256": "4" * 64,
               "producer": {"job": "job_target_catalog"}}]
    boundary = accepted({"app.py": functions("f0", "f1"), "b.py": functions("g0", "g1")},
                        hints=[("app.py", 5, 5)], extra_shards=shards)
    boundary.rows.extend(record(boundary, f"site-{number}", "sink_site", (1, 1), path="b.py", shard="alternate")
                         for number in range(400))
    index = boundary.resolver.subject_index(100)
    assert index.by_component["api"].hints.keys() == {"app.py", "b.py"}
    assert index.unread == {"sink_site": 1}


def test_components_without_a_target_class_are_named_with_their_source_files():
    text = evidence_gap()
    items = [{"component_id": f"component:{number:04d}", "gaps": [text],
              "source_support": {"supported_files": number}} for number in range(1, 46)]
    items.append({"component_id": "component:0099", "gaps": ["other gap"], "source_support": {"supported_files": 9}})
    other, line = sorted(classification_gaps(items), key=lambda gap: gap.startswith(text))
    assert other == "other gap"
    assert line.startswith(text) and "45 of 46 components" in line and "1035 supported source files" in line
    assert "component:0045 (45), component:0044 (44)" in line and line.endswith("; 5 more")


def evidence_gap():
    from appsec_review.owasp_workbench import engine
    return sorted(engine._CLASS_GAPS)[0]


@pytest.fixture
def answers(monkeypatch):
    store = evidence._ReadAnswers(1 << 20)
    monkeypatch.setattr(evidence, "_READ_ANSWERS", store)
    return store


def test_a_repeated_read_is_not_built_again_but_is_checked_again(accepted, settings, answers, monkeypatch):
    boundary = accepted({"app.py": SQL * 100})
    resolver, identity = boundary.resolver, boundary.files[0].identity
    built = []
    real = resolver._excerpt
    monkeypatch.setattr(resolver, "_excerpt", lambda *args, **kwargs: built.append(1) or real(*args, **kwargs))

    def read(max_lines=20):
        return resolver.materialize(identity, component_id="api", max_lines=max_lines)

    first = read()
    kept = deepcopy(first)
    first["reference"]["locator"]["lines"][1] = 9999
    first["limitations"].append("changed by a caller")
    attempts, truncations = resolver.metrics["attempts"], resolver.metrics["truncations"]
    assert read() == kept and built == [1]
    assert resolver.metrics["attempts"] == attempts + 1 and resolver.metrics["truncations"] == truncations + 1
    assert read(max_lines=30) != kept and built == [1, 1]
    boundary.data["app.py"] = SQL.encode() * 101
    with pytest.raises(ValueError, match="target source changed"):
        read()


def test_kept_answers_stay_within_their_byte_bound():
    store = evidence._ReadAnswers(100)
    for number in range(10):
        store.put(str(number), {"text": "x" * 30})
    store.put("huge", {"text": "x" * 200})
    assert store.size <= 100
    assert store.get("9") == {"text": "x" * 30} and store.get("0") is None and store.get("huge") is None
