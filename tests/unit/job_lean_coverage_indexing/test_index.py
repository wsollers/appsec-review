"""The index over a made-up target: what it says about functions, findings and missing input."""
from __future__ import annotations

from contextlib import closing
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

import pytest

from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_lean_coverage_indexing import JOB_ID, job as job_module
from appsec_review.lean.coverage import builder
from appsec_review.lean.coverage.query import LeanCoverage
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import undecided
from appsec_review.lean.determination.helper_module import with_definitions
from appsec_review.lean.determination.model import BoundaryBody, BoundaryFunction, ReturnReason
from appsec_review.runtime.artifacts import current_link_path
from appsec_review.runtime.oom_guard import OOM_QUIESCE_MAX_SECONDS_ENV
from tests.unit.lean_determination.examples import FUNCTIONS, PATH, Target, claim, freeze, function

from .run import File, built, document, findings, lean, run

HAND_WRITTEN = function("check", 31, "check")


def shipped_lean(start: int, end: int) -> list[File]:
    """Lean the target ships, about some lines of its source."""
    return [document(A.LEAN_FORMALIZATION_SUMMARY, "summary.json", {"status": "available", "build_verified": True}),
            document(A.LEAN_FORMALIZATION_COVERAGE, "coverage.json", {"files": [{
                "path": PATH, "coverage_status": "Partial", "model_fidelity": "whole_value_model", "excerpt_verified": True,
                "lean_modules": ["Spec.Check"], "modeled_line_ranges": [[start, end]]}]})]


def left_to_an_assumption(target: Target, name: str) -> list[File]:
    returns = ReturnReason(V.ReturnKind.RETURNS, "the last block returns", PATH, 30)
    manifest = replace(target.manifest, boundary_functions=(BoundaryFunction.of(
        name, V.BoundarySource.CONTRACT, ("caller-length",), (BoundaryBody(name, PATH, None, False, (returns,), ()),),
        ("caller-length",)),))
    rows = lean(target, compared=False)
    return [document(row[0], row[1], manifest) if row[0] is A.LEAN_MODEL_MANIFEST else row for row in rows]


def test_every_function_has_a_kind_and_a_reason(tmp_path: Path) -> None:
    target = Target(functions=(*FUNCTIONS, HAND_WRITTEN), not_modeled=frozenset({"parse"}))
    outcome = run(tmp_path, [*left_to_an_assumption(target, "serve"), *shipped_lean(31, 40), *built(tmp_path / "built")])
    rows = {row["function_key"]: row for row in outcome.rows("functions")}

    assert {key: row["kind"] for key, row in rows.items()} == {
        "release|read_u16": "model", "release|parse": "contract_without_model", "release|serve": "none",
        "release|check": "target_lean", "release|main": "none", "(build)|extra@src/packet.cpp": "none"}
    assert {key: [why["code"] for why in row["why_no_model"]] for key, row in rows.items()} == {
        "release|read_u16": [], "release|parse": ["inline_assembly"], "release|serve": ["left_to_an_assumption", "no_contract"],
        "release|check": ["no_contract"], "release|main": ["no_contract"],
        "(build)|extra@src/packet.cpp": ["no_contract"]}
    assert "can return, which contradicts caller-length" in rows["release|serve"]["why_no_model"][0]["detail"]
    assert "assumption_contradicted_by_compiled_code" in outcome.codes
    assert {row["function_key"] for row in outcome.rows("functions", path=PATH, start_line=20, end_line=32)} == {
        "release|parse", "release|serve", "release|check"}
    [checked] = outcome.one("function", function="check")["target_lean_records"]
    assert checked["lean_modules"] == ["Spec.Check"] and checked["project"]["build_verified"] is True


def test_what_ships_is_shown_beside_the_model(tmp_path: Path) -> None:
    outcome = run(tmp_path, [*lean(Target()), *built(tmp_path / "built")])

    assert {row["function_key"]: row["binary_status"] for row in outcome.rows("functions")} == {
        "release|parse": "in_binary", "release|read_u16": "inlined_only", "release|serve": "in_no_binary",
        "release|main": "in_binary", "(build)|extra@src/packet.cpp": "in_binary"}
    parse = outcome.one("function", function="parse")
    [place] = parse["in_binaries"]
    assert (place["build_id"], place["ranges"], place["separate_copies"]) == ("ab12", [["0x1000", "0x1040"]], 1)
    [difference] = parse["models"][0]["difference_to_shipped"]
    assert difference == {"binary": "server", "only_model": ["-O0"], "only_built": ["-O2", "-g", "-DNDEBUG"]}
    assert "does not show that a Lean model behaves like that code" in parse["note"]
    [copy] = outcome.one("function", function="read_u16")["in_binaries"]
    assert [row["function"] for row in copy["inlined_into"]] == ["parse"] and not copy["ranges"]
    assert outcome.one("gaps", code="built_function_not_in_inventory")["subject"] == "(build)|extra@src/packet.cpp"


def test_a_model_that_ships_nowhere_is_a_gap(tmp_path: Path) -> None:
    outcome = run(tmp_path, [*lean(Target(scope=("serve", "parse", "read_u16"), called=("serve",))),
                             *built(tmp_path / "built")])
    assert outcome.one("gaps", code="modeled_function_in_no_binary")["subject"] == "release|serve"


def test_the_level_comes_from_a_comparison_of_this_model_only(tmp_path: Path) -> None:
    target = Target()
    compared = dict(target.state.correspondences)
    other = replace(compared["parse"], model=replace(compared["parse"].model, sha256="0" * 64))
    outcome = run(tmp_path, [*lean(target, compared=False),
                             document(A.LEAN_FUNCTION_CORRESPONDENCE, "c/read_u16.json", compared["read_u16"]),
                             document(A.LEAN_FUNCTION_CORRESPONDENCE, "c/parse.json", other)])
    assert {row["function_key"]: row["level"] for row in outcome.rows("functions", component="release/packet")} == {
        "release|parse": "not_compared", "release|read_u16": "tested"}
    assert "correspondence_for_other_model" in outcome.codes


def test_a_finding_whose_code_is_not_in_the_source_is_at_no_function(tmp_path: Path) -> None:
    """Its line number is that of another version, so the function there now is not the one it is about."""
    target = Target()
    other = claim(target).with_gaps(V.ClaimGap.LOCATION_NOT_IN_SNAPSHOT)
    outcome = run(tmp_path, [*lean(target), *findings(target, (other,))])
    assert [row["claim_id"] for row in outcome.rows("findings")] == ["V-1"]
    assert not outcome.one("function", function="parse")["findings"]


def test_findings_name_their_statement_or_why_there_is_none(tmp_path: Path) -> None:
    target = Target()
    stated, unstated, waiting = claim(target), claim(target, claim_id="V-2", source_finding_id="V-2"), claim(
        target, claim_id="V-3", source_finding_id="V-3")
    frozen = freeze(target, stated)
    outcome = run(tmp_path, [*lean(target), *findings(
        target, (stated, unstated, waiting), (frozen,),
        (undecided(unstated, V.UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, "No template fits."),),
        target.checks(stated, frozen, V.CheckAnswer.NO))])
    rows = {row["claim_id"]: row for row in outcome.rows("findings")}

    assert {key: row["status"] for key, row in rows.items()} == {
        "V-1": "statement", "V-2": "no_statement", "V-3": "not_examined"}
    [statement] = rows["V-1"]["statements"]
    assert (statement["lean_statement"], statement["statement_sha256"]) == (
        with_definitions(frozen.statement), frozen.statement_sha256)
    assert [(row["answer"], row["about_the_current_statement"]) for row in rows["V-1"]["checks"]] == [("no", True)]
    [result] = rows["V-2"]["results"]
    assert (result["undecided_reason"], result["explanation"]) == ("property_not_expressible", "No template fits.")
    assert rows["V-3"]["traced"]["note"] == "It was traced."
    assert {row["user_id"] for row in outcome.rows("assumption_users", assumption_id="caller-length")} == {"parse", "V-1"}
    assert [row["claim_id"] for row in outcome.rows("findings", assumption_id="caller-length")] == ["V-1"]
    assert len(outcome.rows("findings", path=PATH, start_line=14)) == 3
    assert not outcome.rows("findings", path=PATH, start_line=15)
    assert {row["how"] for row in outcome.one("function", function="parse")["findings"]} == {
        "at_a_location", "statement_is_about", "statement_relies_on"}


def test_results_of_the_older_jobs_are_kept_apart(tmp_path: Path) -> None:
    target = Target()
    older = document(A.LEAN_FINDING_RESULTS, "results.json", {"claim_id": "V-1", "verdict": "SUPPORTED"})
    alone = run(tmp_path / "alone", [older])
    assert not alone.rows("findings") and alone.one("earlier_jobs", finding="V-1")["state"] == "SUPPORTED"
    assert "missing_input" in alone.codes

    [finding] = run(tmp_path / "both", [older, *lean(target), *findings(target, (claim(target),))]).rows("findings")
    assert finding["outcome"] is None and [row["state"] for row in finding["earlier_jobs"]] == ["SUPPORTED"]


def test_totals_count_functions_without_a_contract(tmp_path: Path) -> None:
    outcome = run(tmp_path, [*lean(Target()), *shipped_lean(200, 201)])
    for filters in ({}, {"path": PATH}):
        total = outcome.one("summary", **filters)
        assert (total["functions"], total["by_kind"]) == (4, {"model": 2, "none": 1, "target_lean": 1}), filters
    component = outcome.one("summary", component="release/packet")
    assert component["functions"] == 2 and component["details"]["status"] == "modeled"


def test_missing_and_unreadable_input_is_never_no_lean(tmp_path: Path) -> None:
    target = Target()
    files = [(row[0], row[1], b'{"schema": "appsec-review/an-older-format/1"}')
             if row[0] is A.LEAN_COMPONENT_CONTRACT else row for row in lean(target)]
    outcome = run(tmp_path, files, source="two")

    assert {row["kind"] for row in outcome.rows("functions")} == {"unknown"}
    assert {row["binary_status"] for row in outcome.rows("functions")} == {"not_checked"}
    assert {"unreadable_input", "missing_input", "no_binary_evidence", "other_source_state"} <= outcome.codes
    assert outcome.status["terminal_status"] == "COMPLETED_WITH_GAPS" and outcome.gaps
    missing = {row["subject"] for row in outcome.rows("gaps", code="missing_input")}
    assert {"job_lean_formalization/lean_formalization_coverage", "job_debug_symbol_indexing/normalized_symbols",
            "job_post_build_security_assessment/build_security", "job_lean_claim_intake/lean_claim_set"} <= missing


MODELS, CLAIMS, OLDER = A.LEAN_MODEL_MANIFEST.job, A.LEAN_CLAIM_SET.job, A.LEAN_FINDING_RESULTS.job
#: Read only if the record that lists them is there, or not at all.
CONDITIONAL = (A.LEAN_FACT_STATEMENT, A.LEAN_FACT_PROOF, A.LEAN_MAINTENANCE_ROUND, A.DEBUG_SYMBOL_SUMMARY)


@pytest.fixture
def no_wait_for_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    """The guard retries a crashed job at once, however little memory the host has free."""
    monkeypatch.setenv(OOM_QUIESCE_MAX_SECONDS_ENV, "0")


@pytest.mark.usefixtures("no_wait_for_memory")
@pytest.mark.parametrize("job_id", sorted({artifact.job for artifact in job_module.CONSUMES} - {MODELS, CLAIMS}))
def test_what_the_runtime_leaves_for_a_failed_job_is_missing_input(tmp_path: Path, job_id: str) -> None:
    target = Target()
    outcome = run(tmp_path, [*lean(target), *findings(target, (claim(target),))], crashed=(job_id,))

    assert outcome.rows("functions") and outcome.rows("findings") and not outcome.rows("earlier_jobs")
    missing = {row["subject"]: row["detail"] for row in outcome.rows("gaps", code="missing_input")}
    assert {name for name, detail in missing.items() if detail.startswith("its job failed: ")} == {
        f"{artifact.job}/{artifact.name}" for artifact in job_module.CONSUMES
        if artifact.job == job_id and artifact not in CONDITIONAL}
    assert "unreadable_input" not in outcome.codes


@pytest.mark.usefixtures("no_wait_for_memory")
@pytest.mark.parametrize(("job_id", "part"), ((MODELS, "functions"), (OLDER, "findings")))
def test_a_run_whose_only_lean_job_failed_is_not_one_without_lean(tmp_path: Path, job_id: str, part: str) -> None:
    outcome = run(tmp_path, (), crashed=(job_id,))
    assert outcome.status["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert f"no_{part}_shard" in outcome.index.gap_notes(part)
    assert any(f"no {part} part" in reason and job_id in reason for reason in outcome.gaps)


@pytest.mark.usefixtures("no_wait_for_memory")
def test_a_failed_job_without_lean_leaves_the_index_not_applicable(tmp_path: Path) -> None:
    outcome = run(tmp_path, (), crashed=(A.NORMALIZED_SYMBOLS.job,))
    assert outcome.status["terminal_status"] == "NOT_APPLICABLE"


def test_a_run_without_lean_is_not_applicable(tmp_path: Path) -> None:
    outcome = run(tmp_path, built(tmp_path / "built"))
    assert outcome.status["terminal_status"] == "NOT_APPLICABLE" and outcome.index is None and not outcome.gaps


@pytest.mark.parametrize(("broken", "left", "missing"), (
    ("build_functions", "findings", "functions"), ("build_findings", "functions", "findings")))
def test_a_part_that_fails_leaves_the_other_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, broken: str, left: str,
                                                missing: str) -> None:
    def fail(*_args: object, **_options: object) -> None:
        raise RuntimeError("broken")

    monkeypatch.setattr(job_module, broken, fail)
    target = Target()
    outcome = run(tmp_path, [*lean(target), *findings(target, (claim(target),))])
    assert outcome.status["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert outcome.rows(left) and not outcome.rows(missing)
    assert f"no_{missing}_shard" in outcome.index.gap_notes(missing)


def test_every_row_names_the_stored_file_it_came_from(tmp_path: Path) -> None:
    target = Target()
    stated = claim(target)
    outcome = run(tmp_path, [*lean(target), *shipped_lean(1, 10), *built(tmp_path / "built"),
                             *findings(target, (stated,), (freeze(target, stated),))])
    folder = current_link_path(outcome.run_root, JOB_ID) / "out" / A.LEAN_COVERAGE_INDEX.name
    seen = 0
    for shard in sorted(folder.glob("*.sqlite")):
        with closing(sqlite3.connect(f"file:{shard}?mode=ro", uri=True)) as database:
            tables = [name for (name,) in database.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'lean_%'")]
            lists = dict(database.execute("SELECT source_list, record_json FROM lean_source_lists"))
            assert len(set(lists.values())) == len(lists)
            for table in tables:
                cursor = database.execute(f"SELECT * FROM {table}")
                columns = [column[0] for column in cursor.description]
                for values in cursor:
                    row = dict(zip(columns, values, strict=True))
                    if table in ("lean_gaps", "lean_totals", "lean_source_lists") or row.get("status") == "missing":
                        continue
                    record = json.loads(row["record_json"])
                    sources = [{**row, **record}] if table == "lean_sources" else json.loads(lists[record["source_list"]])
                    assert sources, (table, row)
                    for source in sources:
                        seen += 1
                        content = (outcome.run_root / source["path"]).read_bytes()
                        assert hashlib.sha256(content).hexdigest() == source["sha256"], (table, source["path"])
    assert seen > 20


def test_rows_share_one_stored_list_of_sources_and_are_read_back_whole(tmp_path: Path) -> None:
    sources = [{"path": "contract.json", "sha256": "1" * 64}, {"path": "manifest.json", "sha256": "2" * 64}]
    uses = [{"assumption_id": "a", "component": "c", "function_key": None, "how": "own_model", "sources": sources,
             "user_id": f"f{number}", "user_kind": "function"} for number in range(3)]
    functions = [{**dict.fromkeys(builder.FUNCTION_ROWS.columns), "function_key": "f", "start_line": 3, "in_inventory": True,
                  "components": ["c"], "sources": sources[:1]}]
    path = tmp_path / "functions.sqlite"
    builder.CoverageBuilder(path, shard=builder.FUNCTIONS, fingerprint="0" * 64, target_snapshot="s", rows={
        builder.ASSUMPTION_USES.name: uses, builder.FUNCTION_ROWS.name: functions}).build()

    index = LeanCoverage({}, {builder.FUNCTIONS: SimpleNamespace(connect_sqlite=lambda: sqlite3.connect(path))})
    assert index.query("assumption_users", limit=9, assumption_id="a") == (uses, False)
    [row], _more = index.query("functions", limit=9)
    assert row == functions[0] and row["in_inventory"] is True
    with closing(sqlite3.connect(path)) as database:
        assert database.execute("SELECT count(*) FROM lean_source_lists").fetchone() == (2,)
        assert {tuple(json.loads(record)) for (record,) in database.execute("SELECT record_json FROM lean_assumption_uses")} \
            == {("function_key", "how", "source_list")}
