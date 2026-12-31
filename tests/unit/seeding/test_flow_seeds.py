"""Seeds for the ends and the way of reported data flows (docs/architecture/seeded-codeql-neighborhoods.md 4)."""
from __future__ import annotations

from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review import seeding
from appsec_review.config import CodeQLExportSettings
from appsec_review.jobs.job_codeql_analysis import job as codeql_job
from appsec_review.jobs.job_codeql_analysis.planning import SCOPE_SCHEMA, CodeQLScope
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, SourceLocation, write_manifest,
)
from appsec_review.retrieval.index import INDEX_SCHEMA
from appsec_review.storage import file_sha256
from tests.test_codeql_seeded_export import _settings

SNAPSHOT = "f" * 64
FILES = ("game/net.cpp", "game/parse.cpp", "game/sink.cpp", "third_party/z.cpp")
LANGUAGE = "cpp"


def _scope() -> CodeQLScope:
    entries = tuple({"path": path, "sha256": "a" * 64, "size_bytes": 12} for path in FILES)
    return CodeQLScope(SCOPE_SCHEMA, f"codeql-unit-{'a' * 24}", LANGUAGE, ("C++",), "manual", ".", entries,
                       f"build-unit-{'a' * 20}", "a" * 64, "e" * 64, True)


def _step(path: str, line: int, flow: int = 0) -> dict:
    return {"code_flow": flow, "thread_flow": 0, "location": {"path": path, "start_line": line, "end_line": line}}


def _shard(run: Path, findings: list[tuple[str, str, list[dict]]]) -> dict:
    """One CodeQL shard; each finding is (rule, severity, steps) and is located at its last step.

    A finding with a single step is a point finding, which CodeQL reports without a flow.
    """
    path = run / "data" / "indices" / "observations" / "own.sqlite"
    path.parent.mkdir(parents=True, exist_ok=True)
    builder = IndexBuilder(path, name="observations", fingerprint="b" * 64, target_snapshot=SNAPSHOT, shard_id="own")
    for ordinal, (rule, severity, steps) in enumerate(findings):
        end = [step for step in steps if step["code_flow"] == 0][-1]["location"]
        builder.add_entity(EntityRecord(
            LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"ordinal": ordinal}),
            f"own-{ordinal}", rule, rule,
            {"tool_id": "codeql", "native_rule_id": rule, "native_severity": severity, "category": "source_sast",
             "flows": steps if len(steps) > 1 else []},
            SourceLocation(SNAPSHOT, end["path"], "a" * 64, 0, 10, end["start_line"], end["end_line"], 1, 1,
                           {}, "producer-line-location", 1.0)))
    return asdict(IndexIdentity("observations", INDEX_SCHEMA, builder.build(), "b" * 64,
                                path.relative_to(run).as_posix(), {"job": "job_codeql_analysis"}, (), "own"))


def _plan(tmp_path: Path, findings, *, limit: int) -> seeding.ScopeSeeds:
    run, scope = tmp_path / "run", _scope()
    manifest = run / "manifests" / "upstream.json"
    write_manifest(manifest, run_id="run", target_snapshot=SNAPSHOT, target_root=tmp_path, indexes=())
    reference = {"path": manifest.relative_to(run).as_posix(), "sha256": file_sha256(manifest)}
    typed = replace(_settings("seeded"), export_queries=CodeQLExportSettings(seed_limit=limit))
    unit = SimpleNamespace(job=SimpleNamespace(run_root=run, config=SimpleNamespace(typed_settings=typed)),
                           output=lambda _name: {"upstream_manifests": [reference]})
    return codeql_job._seed_plan(unit, [scope], extra_observation_shards=[_shard(run, findings)]).for_scope(
        scope.scope_id)


def test_every_step_of_a_high_flow_is_seeded_and_keeps_the_finding_as_its_source(tmp_path: Path) -> None:
    flow = [_step("game/net.cpp", 10), _step("game/parse.cpp", 20), _step("outside/lib.h", 5),
            _step("game/sink.cpp", 30), _step("game/net.cpp", 99, flow=1), _step("game/sink.cpp", 30, flow=1)]
    selected = _plan(tmp_path, [("alloc-size", "high", flow)], limit=10)

    # The finding's second flow starts elsewhere, so its start is seeded too.
    assert selected.rows == (("game/net.cpp", 10, 10), ("game/net.cpp", 99, 99), ("game/parse.cpp", 20, 20),
                             ("game/sink.cpp", 30, 30))
    assert (selected.total, selected.dropped, selected.flow_ends) == (4, 0, (("high", 3, 0),))
    assert [seed.sources[0].tier == seeding.FLOW_STEP_TIER for seed in selected.seeds] == [True, True, True, False]
    assert len({source.observation_id for seed in selected.seeds for source in seed.sources}) == 1


@pytest.mark.parametrize("severity", ["medium", "low"])
def test_a_lesser_flow_seeds_its_two_ends_after_severer_findings(tmp_path: Path, severity: str) -> None:
    flow = [_step("game/net.cpp", 10), _step("game/parse.cpp", 20), _step("game/sink.cpp", 30)]
    findings = [("minor", severity, flow), ("point", "high", [_step("game/sink.cpp", 90)])]
    selected = _plan(tmp_path / "all", findings, limit=10)
    assert selected.rows == (("game/net.cpp", 10, 10), ("game/sink.cpp", 30, 30), ("game/sink.cpp", 90, 90))
    assert selected.dropped == 0

    tight = _plan(tmp_path / "tight", findings, limit=1)
    assert tight.rows == (("game/sink.cpp", 90, 90),)
    assert tight.flow_ends == ((severity, 2, 2),)


@pytest.mark.parametrize("language, suffix, separator", [("cpp", ".cpp", "\\"), ("java", ".java", "/")])
def test_severe_flow_ends_come_before_every_other_finding(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, language: str, suffix: str, separator: str) -> None:
    files = tuple(f"game/f{number}{suffix}" for number in range(6))
    monkeypatch.setattr(f"{__name__}.FILES", files)
    monkeypatch.setattr(f"{__name__}.LANGUAGE", language)

    def at(number: int, line: int) -> dict:
        return _step(files[number].replace("/", separator), line)

    # Longer than the places the way between may use, so neither flow can be seeded whole.
    flows = [(f"flow{first}", "high", [at(first, 1), *(at(first + 1, line) for line in range(50, 900, 50)),
                                       at(first + 2, 9)]) for first in (0, 3)]
    points = [(f"point{line}", "critical", [_step(files[1], line)]) for line in range(1001, 1041)]
    selected = _plan(tmp_path, [*points, *flows], limit=6)
    rows = {row[:2] for row in selected.rows}

    assert {(files[0], 1), (files[2], 9), (files[3], 1), (files[5], 9)} <= rows
    assert len(rows & {(files[1], line) for line in range(1001, 1041)}) == 2
    assert selected.flow_ends == (("high", 4, 0),)

    fewer = _plan(tmp_path / "fewer", [*points, *flows], limit=3)
    assert {row[:2] for row in fewer.rows} < {(files[0], 1), (files[2], 9), (files[3], 1), (files[5], 9)}
    gaps = seeding.seeded_section(depth=1, seed_limit=3, scope_seeds=fewer, plan=seeding.SeedPlan())["gaps"]
    assert "flow_ends_left_out: 1 of 4 ends of reported flows were not seeded (high 1 of 4)" in gaps


def test_the_way_between_leaves_places_to_other_findings_and_the_rest_are_counted_as_dropped(tmp_path: Path) -> None:
    long_flow = [_step("game/net.cpp", line) for line in range(1, 5)]
    short_flow = [_step("game/parse.cpp", 1), _step("game/sink.cpp", 2)]
    points = [(f"point{line}", "critical", [_step("game/sink.cpp", line)]) for line in range(50, 60)]
    selected = _plan(tmp_path, [("a-long", "high", long_flow), ("b-short", "high", short_flow), *points], limit=6)

    kept = {(path, start) for path, start, _end in selected.rows}
    assert len(kept) == 6
    assert selected.total == 16 and selected.dropped == 10


def test_flow_ends_are_kept_first_party_first_and_rules_take_turns() -> None:
    def flow(rule: str, *steps: tuple[str, int], rank: int = 1) -> seeding.ReportedFlow:
        source = seeding.SeedSource("codeql", rule, "high", f"{rule}:{steps}", "current_observation", "flow_step")
        return seeding.ReportedFlow(tuple((path, line, line) for path, line in steps), source, rank)

    noisy = [flow("noisy", ("game/net.cpp", 1), ("game/sink.cpp", line)) for line in range(10, 40)]
    other = flow("other", ("game/parse.cpp", 1), ("game/sink.cpp", 5))
    long = flow("a-long", *(("game/net.cpp", line) for line in range(100, 1100, 100)))
    vendored = flow("vendored", ("game/net.cpp", 2), ("third_party/z.cpp", 3), rank=0)
    kept = [seed.key[:2] for seed in seeding.select_flow_seeds(
        [vendored, *noisy, other, long], limit=6, path_tier=codeql_job.codeql_seed_path_tier)]

    assert kept == [("game/net.cpp", 1), ("game/net.cpp", 100), ("game/net.cpp", 1000), ("game/parse.cpp", 1),
                    ("game/sink.cpp", 5), ("game/sink.cpp", 10)]


def test_every_finding_keeps_its_ends_before_any_finding_gets_a_further_start() -> None:
    first = _reported("a", ("src/a.cpp", 1), ("src/a.cpp", 90), rank=0, outside=True)
    further = [replace(_reported("a", (f"src/a{n}.cpp", 1), ("src/a.cpp", 90), rank=0, outside=True), alternative=True)
               for n in range(9)]
    later = _reported("z", ("src/z.cpp", 1), ("src/z.cpp", 90), outside=True)
    kept = _keys([*further, first, later], 5)

    assert {("src/a.cpp", 1), ("src/a.cpp", 90), ("src/z.cpp", 1), ("src/z.cpp", 90)} <= kept
    assert len(kept) == 5


def _reported(rule: str, *steps: tuple[str, int], rank: int = 1, outside: bool = False) -> seeding.ReportedFlow:
    source = seeding.SeedSource("codeql", rule, "high", f"{rule}:{steps}", "current_observation", "flow_step")
    return seeding.ReportedFlow(tuple((path, line, line) for path, line in steps), source, rank, outside)


def _keys(flows, limit: int) -> set[tuple[str, int]]:
    return {seed.key[:2] for seed in seeding.select_flow_seeds(
        flows, limit=limit, path_tier=codeql_job.codeql_seed_path_tier)}


def test_severe_inside_flows_cannot_crowd_out_flows_from_outside_input() -> None:
    severe = [_reported(f"severe{n}", *((f"src/s{n}_{part}.cpp", 1) for part in range(12)), rank=0) for n in range(30)]
    outside = [_reported("alloc-size", ("src/io.cpp", 7), ("src/io.cpp", 9), (f"src/load{n}.cpp", 5), outside=True)
               for n in range(40)]
    other = _reported("alloc-size", ("src/pipe.cpp", 3), ("src/pipe.cpp", 90), outside=True)
    flows = [*severe, *outside, other]
    kept = _keys(flows, 100)

    assert len(kept) == 100
    assert {("src/io.cpp", 7), ("src/pipe.cpp", 3), ("src/pipe.cpp", 90)} <= kept
    assert sum(path.startswith("src/load") for path, _line in kept) == 40
    assert sum(path.startswith("src/s") for path, _line in kept) >= 48
    assert _keys(reversed(flows), 100) == kept


def test_each_outside_source_is_covered_before_one_source_gets_a_second_flow() -> None:
    crowd = [_reported("a", ("src/a.cpp", 1), (f"src/a{n}.cpp", 1), outside=True) for n in range(9)]
    lone = [_reported("b", (f"src/z{n}.cpp", 1), (f"src/z{n}.cpp", 80), outside=True) for n in range(2)]
    severe = [_reported(f"severe{n}", (f"src/s{n}.cpp", 1), (f"src/s{n}.cpp", 80), rank=0) for n in range(9)]
    kept = _keys([*crowd, *lone, *severe], 12)

    assert {(f"src/z{n}.cpp", line) for n in range(2) for line in (1, 80)} <= kept
    assert ("src/a.cpp", 1) in kept
    assert sum(path.startswith("src/s") for path, _line in kept) == 6


def test_unused_outside_places_go_to_the_other_flows() -> None:
    severe = [_reported(f"severe{n}", (f"src/s{n}.cpp", 1), (f"src/s{n}.cpp", 80), rank=0) for n in range(9)]
    assert len(_keys(severe, 10)) == 10


def test_a_long_flow_keeps_its_ends_and_evenly_spread_places_between() -> None:
    steps = [("src/start.cpp", 5), ("src/start.cpp", 8), *((f"src/m{n:02}.cpp", 1) for n in range(20)),
             ("src/end.cpp", 2)]
    rival = _reported("z-rival", ("src/r.cpp", 1), ("src/r.cpp", 80))
    kept = _keys([_reported("a-long", *steps), rival], seeding.MAX_FLOW_PLACES + 2)

    assert {("src/start.cpp", 5), ("src/end.cpp", 2), ("src/r.cpp", 1), ("src/r.cpp", 80)} <= kept
    middle = sorted(int(path[5:7]) for path, _line in kept if path.startswith("src/m"))
    assert len(middle) == seeding.MAX_FLOW_PLACES - 2
    assert max(b - a for a, b in zip([-1, *middle], [*middle, 20])) <= 4


@pytest.mark.parametrize("message, step, tags, expected", [
    ("This size is derived from [user input (string read by ReadFile)](1).", "flow step", [], True),
    ("With input from [external](1) may overflow.", "flow step", [], True),
    ("With input from [a command-line argument](1) may overflow.", "flow step", [], True),
    ("Depends on a [user-provided value](1).", "flow step", [], True),
    ("Bad size.", "ReadFile output argument", [], True),
    ("Bad size.", "*call to getenv", [], True),
    ("Bad size.", "flow step", ["security", "external/cwe/cwe-089"], True),
    ("Conversion from [Base](1) to Derived is invalid.", "call to operator new", ["external/cwe/cwe-843"], False),
    ("The format argument to [printf](1) is not a literal.", "call to pick", ["external/cwe/cwe-134"], False),
    ("Calls an external command line [helper](1).", "call to readConfig", [], False),
])
def test_outside_input_is_told_from_the_result_itself(message, step, tags, expected) -> None:
    payload = {"message": message, "rule": {"properties": {"tags": tags}},
               "flows": [{**_step("src/a.cpp", 1), "message": step}, {**_step("src/b.cpp", 1), "message": "x"}]}
    assert seeding.starts_outside(payload) is expected
