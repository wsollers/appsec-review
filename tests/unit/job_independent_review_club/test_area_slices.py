"""Every line of a reviewed file is on the club's board and in the turns, however long the file is."""
from __future__ import annotations

from collections import Counter
from contextlib import closing
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import re
from typing import Any

import pytest

from appsec_review.config.independent_club import IndependentClubSettings, parse_independent_club_settings
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.job_independent_review_club import manager as club_manager
from appsec_review.jobs.job_independent_review_club.area_preview import main as area_preview, preview
from appsec_review.jobs.job_independent_review_club.area_slices import (
    SLICE_FILE_CHARS,
    SLICE_ITEM_CHARS,
    is_data_table,
    split_file,
)
from appsec_review.jobs.job_independent_review_club.coordination import ClubCoordinationStore
from appsec_review.jobs.job_independent_review_club.dissection_scope import (
    DissectionBoardScope,
    assemble_dissection_board,
)
from appsec_review.jobs.job_independent_review_club.job import open_club_retrieval_core
from appsec_review.reachability import Edge, Function, Root
from appsec_review.reachability.input_routes import Routes, build as build_routes
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.review.independent_club import AREAS_NOT_CHECKED, ComponentBoardItem, SourceRange
from appsec_review.storage import canonical_json, file_sha256
from tests.config_support import toml_document
from tests.reachability.test_reachability_core import build
from tests.unit.retrieval.test_input_routes_lookup import _forget, publish  # noqa: F401

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "5" * 64
RUN_ID = "2026-12-26-8101"
LONG = "engine/src/long.cpp"
TABLE = "engine/src/table_data.cpp"
SMALL = "engine/src/small.cpp"
NOTES = "engine/docs/notes.txt"
RULES = "engine/docs/rules.txt"
BUNDLED = "engine/src/external/zlib/inflate.c"
UNIT_TEST = "engine/src/test/small_test.cpp"
BUNDLED_NOTES = "engine/src/external/zlib/notes.txt"


def _location(path: str, raw: bytes, start: int, end: int) -> SourceLocation:
    return SourceLocation(
        target_snapshot=SNAPSHOT, path=path, file_sha256=hashlib.sha256(raw).hexdigest(),
        start_byte=0, end_byte=len(raw), start_line=start, end_line=end, start_column=1, end_column=1,
        producer_location={"path": path, "line": start}, mapping_method="source-line-exact", confidence=1.0,
    )


def _shard(run_root: Path, name: str, job: str, entities: list[EntityRecord], **producer: str) -> IndexIdentity:
    fingerprint = index_fingerprint(
        name=name, target_snapshot=SNAPSHOT, producer_artifacts=[{"shard": name}], tool_identity={"job": job},
        parser_identity="test/1", normalizer_identity="test/1", mapping_identity="test/1",
    )
    path = run_root / "data/indices" / name / f"{fingerprint}.sqlite"
    builder = IndexBuilder(path, name=name, fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=name)
    for entity in entities:
        builder.add_entity(entity)
    builder.add_coverage(name, "complete", None)
    return IndexIdentity(
        name, "appsec-review/retrieval-index/2", builder.build(), fingerprint,
        path.relative_to(run_root).as_posix(), {"job": job, **producer}, (), name,
    )


@dataclass
class _Target:
    run_root: Path
    lines: dict[str, list[str]]
    functions: dict[str, tuple[int, int]]
    facts: dict[str, int]
    scope: DissectionBoardScope
    core: RetrievalCore


def _long_file() -> tuple[list[str], list[tuple[str, int, int]]]:
    """More than 3,000 lines of small functions around one function that no slice can hold."""
    lines = ["#include <cstdio>", "static int s_Frames;", ""]
    functions: list[tuple[str, int, int]] = []

    def function(name: str, body: list[str]) -> None:
        functions.append((name, len(lines) + 1, len(lines) + len(body) + 2))
        lines.extend([f"int {name}(int Value) {{", *body, "}", ""])

    for number in range(300):
        function(f"Step{number}", [f"    Value += {number} * s_Frames + {row};" for row in range(6)])
    function("HandleEverything", [f"    if(Value == {row}) Value = Decode(Value, {row});" for row in range(900)])
    for number in range(300, 450):
        function(f"Step{number}", [f"    Value -= {number} * s_Frames + {row};" for row in range(6)])
    return lines, functions


@pytest.fixture
def target(tmp_path: Path) -> _Target:
    return _target(tmp_path)


def _target(tmp_path: Path, projects: tuple[str, ...] = ("engine",), compile_flags: tuple[dict[str, Any], ...] = (),
            ecosystem: str = "cpp") -> _Target:
    """A run whose projects all have the same folder, and so the same files."""
    run_root = tmp_path / "runs" / RUN_ID
    long_lines, functions = _long_file()
    assert len(long_lines) > 3_900
    lines = {
        LONG: long_lines,
        TABLE: ["const int gs_aTable[] = {", *(f"    {{0x{n:04x}, {n}, 'a'}}," for n in range(1_500)), "};"],
        SMALL: ["int Small(int Value) {", "    return Value; // gr\u00f6\u00dfer", "}"],
        NOTES: ["Some notes."],
        RULES: ["allow *"],
        "engine/CMakeLists.txt": ["project(engine)"],
        BUNDLED: ["int inflate(void) { return 0; }"],
        BUNDLED_NOTES: ["Some notes."],
        UNIT_TEST: ["int SmallTest(void) { return 0; }"],
    }
    kinds = {BUNDLED: "vendored", BUNDLED_NOTES: "vendored", UNIT_TEST: "test"}
    texts = {path: ("\n".join(rows) + "\n").encode("latin-1" if path == SMALL else "utf-8")
             for path, rows in lines.items()}
    target_root = tmp_path / "target"
    for path, text in texts.items():
        (target_root / path).parent.mkdir(parents=True, exist_ok=True)
        (target_root / path).write_bytes(text)

    def record(kind: EntityKind, path: str, name: str, start: int, end: int, payload: dict[str, Any]) -> EntityRecord:
        return EntityRecord(
            LogicalIdentity.derive(kind, SNAPSHOT, {"path": path, "name": name, "line": start}),
            name, name, lines[path][start - 1], payload, _location(path, texts[path], start, end),
        )

    direct = {"admissibility": {"direct_eligible": True}, "scope": {"scope_id": "cpp:engine"}}
    graph, named_functions, facts = [], {}, {}
    for name, start, end in [*((name, start, end) for name, start, end in functions), ("Small", 1, 3)]:
        path = SMALL if name == "Small" else LONG
        symbol = record(EntityKind.SYMBOL, path, name, start, end, {"kind": "function", "scope": direct["scope"]})
        sink = record(EntityKind.SINK_SITE, path, f"{name}:sink", end - 1, end - 1,
                      {**direct, "result": {"sink_class": "memory_copy"}})
        named_functions[symbol.identity.value] = (start, end)
        facts[sink.identity.value] = end - 1
        graph += [symbol, sink, record(EntityKind.SOURCE_SPAN, path, f"{name}:span", start, end, {})]
    graph.append(record(EntityKind.SINK_SITE, RULES, "rules:sink", 1, 1, direct))
    components = [record(EntityKind.COMPONENT, SMALL, project, 1, 1, {
        "component_id": project, "name": project, "root": "engine",
        "manifest": "engine/CMakeLists.txt", "ecosystem": ecosystem,
    }) for project in projects]
    flags = [record(EntityKind.PRECOMPUTED_FACT, SMALL, "build_provenance compile_flags", number, number, {
        "fact_type": "compile_flags", "result": result,
    }) for number, result in enumerate(compile_flags, 1)]
    sources = [
        EntityRecord(
            LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": path}), path, path,
            text[:2_000].decode("latin-1"), {"path": path, "disposition": kinds.get(path, "first_party")},
            _location(path, text, 1, len(lines[path])),
        )
        for path, text in texts.items()
    ]
    manifest = run_root / "data/indices/manifests/accepted.json"
    write_manifest(manifest, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=target_root, indexes=(
        _shard(run_root, "source", "job_target_catalog", sources),
        _shard(run_root, "graph", "job_code_graph_index", graph),
        _shard(run_root, "components", "job_target_catalog", components),
        *([_shard(run_root, "precomputed", "job_precomputed_index", flags, query_set="build_provenance")] if flags else ()),
    ))
    sha = file_sha256(manifest)
    scope = assemble_dissection_board(run_root=run_root, manifest_path=manifest, manifest_sha256=sha)
    core = open_club_retrieval_core(
        run_root, manifest_path=manifest, manifest_sha256=sha,
        selection=scope.index_selection, read_view_sha256=scope.read_view_sha256,
    )
    return _Target(run_root, lines, named_functions, facts, scope, core)


def _excerpts(target: _Target, area: ComponentBoardItem, **limits: int) -> tuple[list[dict[str, Any]], list[str]]:
    meta = club_manager.lookup_sast_blind_entity_meta(target.core, area.entity_ids)
    _view, labelled = club_manager._build_area_view(area.entity_ids, area.source_paths, entity_meta=meta)
    excerpts = club_manager.build_inline_module_excerpts(
        target.core, labelled, area_paths=area.source_paths, own_paths=area.source_paths,
        source_ranges=area.source_ranges, **limits,
    )
    return excerpts, club_manager.unshown_source(target.core, area, labelled, excerpts)


def test_turns_show_every_line_of_a_long_file_and_name_every_function_and_fact(target: _Target) -> None:
    board = target.scope.board_items
    big_start, big_end = max(target.functions.values(), key=lambda span: span[1] - span[0])
    for limits in ({}, {
        "max_file_chars": club_manager._RECONCILE_EXCERPT_MAX_FILE_CHARS,
        "max_total_chars": club_manager._RECONCILE_EXCERPT_MAX_TOTAL_CHARS,
    }):
        shown: Counter[int] = Counter()
        for area in board:
            excerpts, missing = _excerpts(target, area, **limits)
            assert not missing
            for excerpt in excerpts:
                assert not excerpt["truncated"]
                if excerpt["path"] != LONG:
                    continue
                first, last = excerpt["start_line"], excerpt["end_line"]
                assert excerpt["excerpt"].split("\n") == target.lines[LONG][first - 1:last]
                shown.update(range(first, last + 1))
        assert set(range(1, len(target.lines[LONG]) + 1)) <= set(shown)
        repeated = [line for line, count in shown.items() if count > 1]
        assert repeated and all(big_start < line <= big_end for line in repeated)

    long_areas = [area for area in board if LONG in area.source_paths]
    assert len(long_areas) > 2
    for eid, (start, end) in target.functions.items():
        for area in board:
            parts = area.ranges_for(LONG)
            if parts and (start, end) != (1, 3):
                assert (eid in area.entity_ids) is any(part.touches(start, end) for part in parts)
    assert set(target.functions) | set(target.facts) <= {eid for area in board for eid in area.entity_ids}
    # Functions that fit are not divided.
    cuts = {part.start_line for area in long_areas for part in area.ranges_for(LONG)} - {1}
    assert not [span for span in target.functions.values() if span != (big_start, big_end)
                and any(span[0] < cut <= span[1] for cut in cuts)]


def test_slices_of_one_file_are_separate_areas_and_keep_their_lines_in_the_store(
    target: _Target, tmp_path: Path,
) -> None:
    board = target.scope.board_items
    assert len({area.area_id for area in board}) == len(board)
    assert len({area.name for area in board}) == len(board)
    store = ClubCoordinationStore(tmp_path / "club.sqlite", run_id=RUN_ID, attempt_id="attempt_0001")
    store.seed_board(board)
    stored = {row["area_id"]: row for row in store.list_board()}
    published = {row["area_id"]: row for row in json.loads(json.dumps(target.scope.to_dict()))["board_items"]}
    for area in board:
        ranges = [part.to_dict() | {"path": part.path} for part in area.source_ranges]
        assert [dict(row) for row in stored[area.area_id].get("source_ranges", ())] == ranges
        assert [dict(row) for row in published[area.area_id].get("source_ranges", ())] == ranges


def test_a_data_table_is_skipped_with_a_record_and_a_table_with_code_is_not(target: _Target) -> None:
    assert not any(TABLE in area.source_paths for area in target.scope.board_items)
    rows = {row["path"]: row for row in target.scope.to_dict()["skipped_sources"]}
    assert rows[TABLE]["lines"] in {len(target.lines[TABLE]), len(target.lines[TABLE]) + 1}
    assert "data table" in rows[TABLE]["reason"]
    assert any(gap["scope_id"] == TABLE for gap in target.scope.producer_gaps)

    assert is_data_table(target.lines[TABLE], has_function=False)
    assert not is_data_table([*target.lines[TABLE], "int Get(int i) { return gs_aTable[i]; }"], has_function=False)
    assert not is_data_table(target.lines[TABLE], has_function=True)


def test_documentation_is_skipped_with_a_record_unless_it_holds_a_direct_fact(target: _Target) -> None:
    on_board = {path for area in target.scope.board_items for path in area.source_paths}
    skipped = {row["path"] for row in target.scope.to_dict()["skipped_sources"]}
    assert NOTES in skipped and NOTES not in on_board
    assert RULES in on_board and RULES not in skipped


def test_code_left_out_by_policy_is_recorded_with_its_disposition(target: _Target) -> None:
    document = target.scope.to_dict()
    on_board = {path for area in target.scope.board_items for path in area.source_paths}
    skipped = {row["path"]: row.get("disposition") for row in document["skipped_sources"]}
    assert skipped[BUNDLED] == "vendored" and skipped[UNIT_TEST] == "test"
    assert BUNDLED_NOTES not in skipped
    code = {path for path in target.lines if path.endswith((".c", ".cpp", "CMakeLists.txt"))}
    assert code <= on_board | set(skipped) and not on_board & set(skipped)
    scopes = [gap["scope_id"] for gap in target.scope.producer_gaps]
    assert {"skipped_sources:vendored", "skipped_sources:test"} <= set(scopes)
    assert not {BUNDLED, UNIT_TEST} & set(scopes)


def test_text_in_another_encoding_is_shown(target: _Target) -> None:
    area = next(area for area in target.scope.board_items if SMALL in area.source_paths)
    excerpts, missing = _excerpts(target, area)
    assert not missing
    text = next(excerpt["excerpt"] for excerpt in excerpts if excerpt["path"] == SMALL)
    assert text.split("\n")[:3] == ["int Small(int Value) {", "    return Value; // gr\u00f6\u00dfer", "}"]


def test_source_spans_of_a_slice_lie_in_its_lines(target: _Target) -> None:
    for area in target.scope.board_items:
        parts = area.ranges_for(LONG)
        if not parts:
            continue
        found: dict[str, dict[str, Any]] = {}
        spans = club_manager.lookup_sast_blind_area_source_spans(
            target.core, [LONG], area_id=area.area_id, meta_out=found, source_ranges=parts,
        )
        assert spans
        for eid in spans:
            first, _dash, last = found[eid]["lines"].partition("-")
            assert any(part.touches(int(first), int(last)) for part in parts)


def test_the_excerpt_cache_drops_what_was_used_longest_ago() -> None:
    size = club_manager._held_bytes([{"excerpt": "x" * 1_000}])
    cache = club_manager._ExcerptCache(budget=2 * size)
    for key in ("a", "b"):
        cache.put(key, [{"excerpt": key * 1_000}])
    assert cache.get("a")
    cache.put("c", [{"excerpt": "c" * 1_000}])
    assert cache.get("a") and cache.get("c") and cache.get("b") is None
    assert cache.used == 2 * size
    cache.put("huge", [{"excerpt": "x" * 10_000}])
    assert cache.get("huge") is None and cache.used == 0


def test_a_line_longer_than_a_slice_is_split_by_characters() -> None:
    lines = ["int a;", "x" * (3 * SLICE_FILE_CHARS), "int b;"]
    ranges = split_file("min.js", lines)
    covered = "".join(lines[1][part.start_char:part.end_char] for part in ranges if part.end_char)
    assert covered == lines[1]
    assert {part.start_line for part in ranges} == {1, 2, 3}
    assert all(part.end_char - part.start_char <= SLICE_FILE_CHARS for part in ranges)
    assert SLICE_ITEM_CHARS <= club_manager._RECONCILE_EXCERPT_MAX_TOTAL_CHARS


def test_a_followup_reads_lines_outside_all_parts_of_the_area() -> None:
    lines = [f"int g_Line{number};" for number in range(1, 1_001)]
    parts = (SourceRange("a.cpp", 201, 400), SourceRange("a.cpp", 401, 600))
    wanted = club_manager._wanted_outside_parts
    assert wanted(lines, parts, [(150, 700)], "", search=False) == [(150, 200), (601, 700)]
    assert wanted(lines, parts, [(300, 500)], "", search=False) == []
    assert wanted(lines, parts, [], "What does g_Line900 hold?", search=True) == [(888, 912)]
    assert wanted(lines, parts, [], "what comes next?", search=True) == [(1, 200), (601, 800)]


def test_a_file_that_a_turn_could_not_read_counts_as_unshown(
    target: _Target, monkeypatch: pytest.MonkeyPatch,
) -> None:
    area = next(area for area in target.scope.board_items if SMALL in area.whole_paths)
    others = set(area.source_paths) - {SMALL}
    meta = club_manager.lookup_sast_blind_entity_meta(target.core, area.entity_ids)
    _view, labelled = club_manager._build_area_view(area.entity_ids, area.source_paths, entity_meta=meta)
    assert any(row["kind"] == "source_file" and row["path"] == SMALL for row in labelled)

    def unshown(recorded: set[str]) -> list[str]:
        return club_manager.unshown_source(target.core, area, labelled, [], recorded=recorded)

    monkeypatch.setattr(RetrievalCore, "read_source_lines", lambda _self, **_: (None, "source file unavailable"))
    assert unshown(others) == [SMALL]
    assert unshown({*others, SMALL}) == []
    monkeypatch.setattr(RetrievalCore, "read_source_lines", lambda _self, **_: ({"lines": [""]}, None))
    assert unshown(others) == []


def _settings() -> IndependentClubSettings:
    raw = toml_document(REPO_ROOT / "appsec-review.toml")
    parsed = parse_independent_club_settings(raw["jobs"]["job_independent_review_club"]["settings"])
    return replace(parsed, teams=1, max_concurrent_inflight_calls=2, max_areas_per_run=1, max_reanalysis_bounces=0)


@pytest.mark.parametrize("cut", [False, True], ids=["complete", "cut"])
def test_an_area_is_reviewed_only_if_its_turns_showed_all_of_its_source(
    target: _Target, monkeypatch: pytest.MonkeyPatch, cut: bool,
) -> None:
    import appsec_review.review.cells as cells

    monkeypatch.setattr(cells.time, "sleep", lambda _seconds: None)
    if cut:
        monkeypatch.setattr(club_manager, "_RECONCILE_EXCERPT_MAX_TOTAL_CHARS", 20_000)
    configuration = target.run_root / "data/configuration"
    configuration.mkdir(parents=True)
    resolved = canonical_json({"jobs": {"job_inference_security_review": {"settings": {"source_dispositions": {}}}}})
    digest = hashlib.sha256(resolved).hexdigest()
    (configuration / "resolved.json").write_bytes(resolved)
    (configuration / "manifest.json").write_bytes(canonical_json({
        "schema": "appsec-review/run-configuration/2", "resolved_sha256": digest,
        "resolved": {"path": "resolved.json", "sha256": digest},
    }))
    area = next(item for item in target.scope.board_items if len(item.ranges_for(LONG)) == 2)
    scope = replace(target.scope, board_items=(area,), omitted_areas=({"area_id": "over the limit"},))

    tasks: list[str] = []

    def infer(request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        task = request.task_input.get("task")
        tasks.append(str(task))
        if task == "select_and_frame_area":
            result: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1", "area_id": area.area_id,
                "selection_reason": "Only area.", "outside_in_question": "Contract?",
                "inside_out_question": "Callers?", "shared_boundaries_noted": [],
            }
        elif task == "reconcile_readings":
            result = {
                "schema": "appsec-review/club-lead-reconciliation/1", "outcome": "no_claim",
                "reconciliation_summary": "Nothing found.", "propositions": [], "cross_team_questions": [],
                "followup_requests": [],
            }
        elif request.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
            result = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": "outside_in" if request.role == "club_outside_in_reviewer" else "inside_out",
                "prediction": "Values are bounded.", "observation_summary": "They are.", "citations": ["A1"],
                "strongest_counterevidence": "None.", "counterevidence_citations": [],
                "uncertainty_and_limits": "None.", "missing_fact": None, "missing_supplier": None,
            }
        else:
            result = {"schema": "appsec-review/club-blue-challenge/1", "challenges": []}
        raw = json.dumps({"schema": request.schema, "action": "final", "result": result})
        return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)

    attempt = target.run_root / "jobs/job_independent_review_club/default/attempt_0001"
    attempt.mkdir(parents=True)
    manager = club_manager.ClubManager(
        run_root=target.run_root, attempt_root=attempt, repository_root=REPO_ROOT, run_id=RUN_ID,
        attempt_id="attempt_0001", settings=_settings(), scope=scope, core=target.core, infer=infer,
        retry_backoff_seconds=(),
    )
    named = {eid for eid in area.entity_ids if eid.startswith(("asr:symbol:", "asr:sink_site:"))}
    assert named and named <= set(manager._cached_area_constructs(area))
    result = manager.run()

    counts = result.accounting.to_dict()
    assert (counts["areas_available"], counts["areas_over_limit"], result.board_document["areas_before_limit"]) == (1, 1, 2)
    unshown = [gap for gap in result.producer_gaps if "did not show all of the area's source" in str(gap["reason"])]
    states = {row["area_id"]: row["state"] for row in result.board_document["board_items"]}
    assert bool(unshown) is cut
    assert (states[area.area_id] == "closed") is not cut
    # An area that stays open is not tried again and again.
    assert Counter(tasks) == Counter({
        "select_and_frame_area": 1, "outside_in_reading": 1, "inside_out_reading": 1, "reconcile_readings": 1,
    })


def test_a_capped_board_keeps_the_areas_closest_to_outside_input_and_says_what_it_left_out(target: _Target) -> None:
    sources = {"run_root": target.run_root, "manifest_path": target.scope.manifest_path,
               "manifest_sha256": target.scope.manifest_sha256}
    before = target.scope.board_items
    assert any(gap["scope_id"] == "board_order" and "job_input_route_index" in gap["reason"] for gap in target.scope.producer_gaps)
    last = next(area for area in reversed(before) if LONG in area.source_paths)
    line = last.ranges_for(LONG)[0].start_line + 30  # Past the lines that the area before it shows too.
    chain = ["Read", "Parse", "Check", "Small"]
    functions = [*(Function(name, name, LONG, line, line + 2, True, False) for name in chain[:3]),
                 Function("Small", "Small", SMALL, 1, 3, True, False)]
    store = build(target.run_root / "engine.sqlite",
                  [Edge(a, b, "direct_call", LONG, line + 1) for a, b in zip(chain, chain[1:])],
                  (Root("Read", "untrusted_input", source="network", detail="recv", path=LONG, line=line + 1),),
                  functions=functions, name="engine")
    publish(target.run_root, [store])
    whole = assemble_dissection_board(**sources)
    assert {area.area_id for area in whole.board_items} == {area.area_id for area in before}
    assert whole.board_items[0].area_id == last.area_id and SMALL in whole.board_items[1].source_paths
    assert whole.read_view_sha256 == target.scope.read_view_sha256 and not whole.leaked_sast_fields
    assert not any(gap["scope_id"] == "board_order" for gap in whole.producer_gaps)
    capped = assemble_dissection_board(**sources, max_areas=1)
    assert [area.area_id for area in capped.board_items] == [last.area_id]
    document = capped.to_dict()
    omitted = document["omitted_areas"]
    assert document["areas_before_limit"] == len(before)
    assert [row["area_id"] for row in omitted] == [area.area_id for area in whole.board_items[1:]]
    assert {row["status"] for row in omitted} == {"not checked"}
    assert (omitted[0]["outside_input"], omitted[0]["steps_from_outside_input"]) == ("network, other process or unknown source", 3)
    # A file with another area on the board is no unchecked file; the omitted area has the lines.
    unchecked = {row["path"] for row in document["skipped_sources"] if "omitted_areas" in row["reason"]}
    assert unchecked == {path for area in before for path in area.source_paths} - {LONG}
    assert any(row["source_paths"] == [LONG] and row["source_ranges"] for row in omitted)
    reason, = [gap["reason"] for gap in capped.producer_gaps if gap["reason"].startswith(AREAS_NOT_CHECKED)]
    assert f"{len(before) - 1} of {len(before)} areas were left out by max_areas_per_run = 1 and not checked, 1 of them with" in reason
    assert f"{len(unchecked)} file(s) are in none of the checked areas" in reason and all(path in reason for path in unchecked)
    text = preview(whole, 1)
    assert text.startswith(f"{len(before)} areas, {len(before)} of them distinct") and "First 1 areas: 1 distinct places" in text and last.area_id in text and capped.board_items[0].area_id == last.area_id
    assert re.search(r"network, other process or unknown source +1 +1/2 +1/1 +\. +\. +0/1 ", text)
    assert "1 with an established way from outside input, 1 with input in the area itself, 0 with a declared handler" in text
    assert re.search(rf"no known route +0 +0/{len(before) - 2} ", text)
    # A run without the index can be shown with files of its own.
    index = target.run_root / "own-index.sqlite"
    build_routes(store, index)
    for published in (target.run_root / "jobs/job_input_route_index").glob("*/current"):
        published.unlink()
    assert assemble_dissection_board(**sources).known_input == {}
    with closing(Routes(index, store)) as own:
        assert preview(assemble_dissection_board(**sources, input_routes=[own]), 1) == text
    assert not whole.to_dict()["omitted_areas"] and whole.to_dict()["areas_before_limit"] == len(before)


def test_documentation_does_not_stop_the_board_if_its_files_have_no_single_owner_and_are_split(tmp_path: Path) -> None:
    scope = _target(tmp_path, ("client", "server"), ecosystem="other").scope
    assert {LONG, SMALL, RULES} <= {path for area in scope.board_items for path in area.source_paths}
    assert NOTES in {row["path"] for row in scope.skipped_sources}


def test_areas_with_the_source_of_another_project_come_last_and_are_counted_apart(tmp_path: Path) -> None:
    flags = tuple({"source_inputs": [f"target:{SMALL}"], "command_facts": [{"ordered_tokens": [{"kind": "define", "safe_value": value}]}]}
                  for value in ("/DSERVER=1", "/DCLIENT=1"))
    target = _target(tmp_path, ("client", "server"), flags, "native")
    scope = target.scope
    sources = {"run_root": target.run_root, "manifest_path": scope.manifest_path, "manifest_sha256": scope.manifest_sha256}
    areas, same = scope.board_items, scope.same_source_as
    own = len(areas) - len(same)
    # The documentation has no project of its own, so there is one area of it.
    assert own == len(same) + 1 and [area.area_id in same for area in areas] == [False] * own + [True] * len(same)
    small = [area for area in areas if SMALL in area.source_paths]
    assert len(small) == 2 and all("different defines for 1 of its" in area.same_source[1] for area in small)
    assert all("doesn't prove" in area.same_source[1] for area in areas if area.area_id in same and area not in small)
    text = preview(scope, own, len(areas))
    assert f"{len(areas)} areas, {own} of them distinct" in text and text.count(f": {own} distinct places") == 2
    assert f"repeats {same[areas[-1].area_id]}" in text

    # Every source line is on the board: only the other project's way to compile it is left out.
    def cut(length: int) -> tuple[DissectionBoardScope, list[str], list[str]]:
        capped = assemble_dissection_board(**sources, max_areas=length)
        gaps = [gap for gap in capped.producer_gaps if gap["scope_id"] in {"board_items", "repeated_areas"}]
        return (capped, [gap["reason"] for gap in gaps if gap["reason"].startswith(AREAS_NOT_CHECKED)],
                [gap["reason"] for gap in gaps if not gap["reason"].startswith(AREAS_NOT_CHECKED)])

    capped, not_checked, repeated = cut(own)
    assert capped.areas_repeated_over_limit == len(same) and not not_checked and f"{len(same)} of {len(areas)} areas" in repeated[0]
    assert {row["same_source_as"] for row in capped.omitted_areas} == set(same.values())
    assert not any("omitted_areas" in row["reason"] for row in capped.skipped_sources)

    # A repeat of an area that is left out as well was not looked at in any form.
    capped, (not_checked,), (repeated,) = cut(1)
    status = {row["area_id"]: row["status"] for row in capped.omitted_areas}
    only = capped.board_items[0].area_id
    assert [area_id for area_id, text in status.items() if text != "not checked"] == [area_id for area_id, first in same.items() if first == only]
    assert f"{len(areas) - 2} of {len(areas)} areas were left out" in not_checked and f"{len(same) - 1} of them with the same source" in not_checked
    assert repeated.startswith(f"1 of {len(areas)} areas") and capped.areas_repeated_over_limit == 1


def test_the_preview_says_what_is_missing_and_refuses_a_run_without_its_source(
    target: _Target, capsys: pytest.CaptureFixture[str],
) -> None:
    arguments = [str(target.run_root), "--manifest", str(target.scope.manifest_path)]
    assert area_preview(arguments) == 0
    assert all(f"note: {gap['reason']}" in capsys.readouterr().out for gap in target.scope.producer_gaps[:1])
    source = Path(json.loads(target.scope.manifest_path.read_text())["target_root"])
    source.rename(source.with_name("moved"))
    with pytest.raises(SystemExit):
        area_preview(arguments)
    assert "the target's source isn't at" in capsys.readouterr().err
