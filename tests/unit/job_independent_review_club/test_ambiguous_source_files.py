"""A first-party file that several components could own is dissected once, and no other area changes for it."""
from __future__ import annotations

from collections import Counter
import hashlib
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs.job_independent_review_club.dissection_scope import (
    DissectionBoardScope,
    assemble_dissection_board,
    resolve_followup_anchor,
)
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.review.independent_club import ComponentBoardItem
from appsec_review.storage import file_sha256

SNAPSHOT = "7" * 64
RUN_ID = "2026-12-27-8101"
SOLUTION = "Microsoft Visual Studio Solution File\n"
CLIENT_ONLY, SERVER_ONLY = "suite/src/client_net.cpp", "suite/src/server_net.cpp"
BOTH, NOBODY = "suite/src/packet.cpp", "suite/src/orphan.cpp"
AMBIGUOUS = (CLIENT_ONLY, SERVER_ONLY, BOTH, NOBODY)
TOOL, LOOSE = "tool/main.cpp", "misc/loose.cpp"
FOLDER = "partition:ownership-unresolved:suite"


def _project(*sources: str) -> str:
    items = "".join(f'<ClCompile Include="..\\..\\src\\{name}" />' for name in sources)
    return ('<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">'
            f"<ItemGroup>{items}</ItemGroup></Project>\n")


def _code(name: str) -> str:
    return f"int {name}(int Value)\n{{\n    return Value + 1;\n}}\n"


FILES = {
    "suite/All.sln": SOLUTION,
    "suite/Core.sln": SOLUTION,
    "suite/gen/client/client.vcxproj": _project("client_net.cpp", "packet.cpp"),
    "suite/gen/server/server.vcxproj": _project("server_net.cpp", "packet.cpp"),
    CLIENT_ONLY: _code("ClientNet"),
    SERVER_ONLY: _code("ServerNet"),
    BOTH: _code("Packet"),
    NOBODY: _code("Orphan"),
    "tool/CMakeLists.txt": "project(tool)\n",
    TOOL: _code("main"),
    LOOSE: _code("Loose"),
}
COMPONENTS = {
    "all": ("suite", "suite/All.sln", None),
    "core": ("suite", "suite/Core.sln", None),
    "client": ("suite/gen/client", "suite/gen/client/client.vcxproj", "cpp"),
    "server": ("suite/gen/server", "suite/gen/server/server.vcxproj", "cpp"),
    "tool": ("tool", "tool/CMakeLists.txt", "cpp"),
}


def _location(path: str, text: str, line: int = 1) -> SourceLocation:
    raw = text.encode()
    return SourceLocation(
        target_snapshot=SNAPSHOT, path=path, file_sha256=hashlib.sha256(raw).hexdigest(),
        start_byte=0, end_byte=len(raw), start_line=line, end_line=max(line, text.count("\n")), start_column=1,
        end_column=1, producer_location={"path": path, "line": line}, mapping_method="source-line-exact",
        confidence=1.0,
    )


def _shard(
    run_root: Path, name: str, producer: dict[str, Any], entities: list[EntityRecord], part: str | None = None,
) -> IndexIdentity:
    shard_id = part or name
    fingerprint = index_fingerprint(
        name=name, target_snapshot=SNAPSHOT, producer_artifacts=[{"shard": shard_id}], tool_identity=producer,
        parser_identity="test/1", normalizer_identity="test/1", mapping_identity="test/1",
    )
    path = run_root / "data/indices" / name / f"{fingerprint}.sqlite"
    builder = IndexBuilder(path, name=name, fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
    for entity in entities:
        builder.add_entity(entity)
    builder.add_coverage(shard_id, "complete", None)
    return IndexIdentity(
        name, "appsec-review/retrieval-index/2", builder.build(), fingerprint,
        path.relative_to(run_root).as_posix(), producer, (), shard_id,
    )


def _entity(kind: EntityKind, name: str, payload: dict[str, Any], location: SourceLocation | None) -> EntityRecord:
    where = location.path if location else ""
    return EntityRecord(
        LogicalIdentity.derive(kind, SNAPSHOT, {"name": name, "path": where}), name, name, name, payload, location)


def _evidence(files: dict[str, str]) -> dict[str, tuple[dict[str, Any], list[EntityRecord]]]:
    """Facts about every reviewed file, about two files at once, and about no file."""
    direct = {"admissibility": {"direct_eligible": True}, "scope": {"scope_id": "cpp:suite"}}
    code = [path for path in files if path.endswith(".cpp")]
    graph = [item for path in code for item in (
        _entity(EntityKind.SYMBOL, f"{path}:function", {**direct, "kind": "function"}, _location(path, files[path])),
        _entity(EntityKind.SINK_SITE, f"{path}:sink", direct, _location(path, files[path], 3)),
    )]
    tags = [_entity(EntityKind.TAG_ASSIGNMENT, f"tag:{path}", {
        "tag": "surface:" + Path(path).stem.replace("_", "-"), "path": path, "assignment_id": f"tag:{path}",
    }, _location(path, files[path])) for path in code]
    tags.append(_entity(EntityKind.TAG_ASSIGNMENT, "derived", {
        "tag": "target:derived", "assignment_id": "derived", "derived_from": [f"tag:{NOBODY}", f"tag:{TOOL}"],
    }, None))
    tags.append(_entity(EntityKind.TAG_ASSIGNMENT, "scanner", {
        "tag": "surface:scanner-only", "path": NOBODY, "assignment_id": "scanner",
        "selection_origin": "scanner_derived", "evidence_origin": "scanner_derived",
    }, None))
    flow = _entity(EntityKind.PRECOMPUTED_FACT, "flow", {
        "result": {"boundary_id": "tb-suite-tool", "source_paths": [NOBODY, TOOL, LOOSE]}}, None)
    build = [
        _entity(EntityKind.BUILD_ACTION, "everything", {"command": "build all"}, None),
        _entity(EntityKind.BUILD_ACTION, "orphan", {"build_points": [{"sources": [NOBODY]}]}, None),
    ]
    return {
        "graph": ({"job": "job_code_graph_index"}, graph),
        "tags": ({"job": "job_security_tagging", "family": "controls"}, tags),
        "precomputed": ({"job": "job_threat_model_generation", "query_set": "threat_boundaries"}, [flow]),
        "build": ({"job": "job_language_build"}, build),
    }


def _board(
    base: Path, *, files: dict[str, str] | None = None, components: tuple[str, ...] = tuple(COMPONENTS),
    unlisted: tuple[str, ...] = (), damaged: tuple[str, ...] = (),
    more: tuple[tuple[str, dict[str, Any], list[EntityRecord], str], ...] = (), **limits: Any,
) -> DissectionBoardScope:
    """``unlisted`` files are missing from the source index, ``damaged`` files changed after they were indexed."""
    files = FILES if files is None else files
    run_root, target_root = base / "runs" / RUN_ID, base / "target"
    for path, text in files.items():
        (target_root / path).parent.mkdir(parents=True, exist_ok=True)
        (target_root / path).write_text(text + ("changed" if path in damaged else ""), encoding="utf-8")
    sources = [_entity(EntityKind.SOURCE_FILE, path, {"path": path, "disposition": "first_party"},
                       _location(path, text)) for path, text in files.items() if path not in unlisted]
    owners = []
    for name in components:
        root, manifest, ecosystem = COMPONENTS[name]
        owners.append(_entity(EntityKind.COMPONENT, name, {
            "component_id": name, "name": name, "root": root, "manifest": manifest, "ecosystem": ecosystem,
        }, _location(manifest, files[manifest])))
    manifest = run_root / "data/indices/manifests/accepted.json"
    write_manifest(manifest, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=target_root, indexes=(
        _shard(run_root, "source", {"job": "job_target_catalog"}, sources),
        _shard(run_root, "components", {"job": "job_target_catalog"}, owners),
        *(_shard(run_root, name, producer, rows) for name, (producer, rows) in _evidence(files).items()),
        *(_shard(run_root, *shard) for shard in more),
    ))
    return assemble_dissection_board(
        run_root=run_root, manifest_path=manifest, manifest_sha256=file_sha256(manifest), **limits)


def _by_id(scope: DissectionBoardScope) -> dict[str, ComponentBoardItem]:
    return {item.component_id: item for item in scope.board_items}


def _owners(item: ComponentBoardItem) -> set[str]:
    return {name for name in item.shared_boundaries if name.startswith(("ownership-unresolved:", "listed-by:"))}


def test_every_file_without_a_single_owner_is_dissected_once(tmp_path: Path) -> None:
    scope = _board(tmp_path)
    board = _by_id(scope)

    shown = Counter(path for item in scope.board_items for path in item.source_paths)
    assert {path: shown[path] for path in FILES if path.endswith(".cpp")} == {
        path: 1 for path in FILES if path.endswith(".cpp")}
    assert max(shown.values()) == 1
    assert not [item for item in scope.withheld_items if "ambiguous" in item.component_id]

    client, server, folder = board["partition:listed-by:client"], board["partition:listed-by:server"], board[FOLDER]
    assert (client.source_paths, server.source_paths) == ((CLIENT_ONLY,), (SERVER_ONLY,))
    assert {BOTH, NOBODY} == set(folder.source_paths)
    assert _owners(client) == {
        "listed-by:client (client)", "ownership-unresolved:all (all)", "ownership-unresolved:core (core)"}
    assert _owners(folder) == {
        f"ownership-unresolved:{name} ({name})" for name in ("all", "core", "client", "server")}

    # The evidence about a file is in the area that shows the file.
    assert {"surface:orphan", "surface:packet", "target:derived"} == set(folder.behavior_tags)
    assert client.behavior_tags == ("surface:client-net",)
    assert "tb-suite-tool" in folder.shared_boundaries
    assert len([eid for eid in folder.entity_ids if eid.startswith("asr:sink_site:")]) == 2
    assert len([eid for eid in folder.entity_ids if eid.startswith("asr:build_action:")]) == 2
    anchor = resolve_followup_anchor(scope, NOBODY)
    assert anchor is not None and anchor.component_id == FOLDER

    # Nothing of a scanner reaches the board.
    assert scope.leaked_sast_fields == ()
    assert "surface:scanner-only" not in str([item.to_dict() for item in scope.board_items])


def test_areas_of_files_with_an_owner_do_not_change(tmp_path: Path) -> None:
    """The key and the content of an area identify the answers already paid for it."""
    every, settled = _board(tmp_path / "every"), _board(tmp_path / "settled", unlisted=AMBIGUOUS)
    added = {"partition:listed-by:client", "partition:listed-by:server", FOLDER}
    assert set(_by_id(every)) - set(_by_id(settled)) == added
    assert {"tool", "partition:misc"} <= set(_by_id(settled))
    assert [item.to_dict() for item in every.board_items if item.component_id not in added] == [
        item.to_dict() for item in settled.board_items]


def test_debug_records_of_every_binary_reach_their_area(tmp_path: Path) -> None:
    """Each binary has its own shard, and a later one names files that no earlier one did."""
    shards = []
    for path in (TOOL, LOOSE, CLIENT_ONLY):
        program = LogicalIdentity.derive(EntityKind.EXECUTABLE, SNAPSHOT, {"name": path})
        record = _entity(EntityKind.SYMBOL, f"debug:{path}", {
            "record_kind": "symbol", "native_key": "1", "artifact_identity": program.value, "compiler_target": "clang",
            "artifact_sha256": "a" * 64, "debug_sha256": "b" * 64,
        }, _location(path, FILES[path]))
        shards.append((path, record, ("debug_symbols", {"job": "job_debug_symbol_indexing"}, [record], Path(path).stem)))
    scope = _board(tmp_path, more=tuple(shard for _path, _record, shard in shards))
    shown = {path: item.entity_ids for item in scope.board_items for path in item.source_paths}
    assert [path for path, record, _shard in shards if record.identity.value not in shown[path]] == []


def test_the_areas_do_not_depend_on_the_order_of_the_catalog(tmp_path: Path) -> None:
    forward, backward = _board(tmp_path / "a"), _board(tmp_path / "b", components=tuple(reversed(COMPONENTS)))
    assert [item.to_dict() for item in forward.board_items] == [item.to_dict() for item in backward.board_items]


def test_an_unreadable_project_is_a_gap_and_its_files_are_reviewed_by_folder(tmp_path: Path) -> None:
    project = "suite/gen/client/client.vcxproj"
    scope = _board(tmp_path, damaged=(project,))
    board = _by_id(scope)
    assert "partition:listed-by:client" not in board
    assert {CLIENT_ONLY, NOBODY} == set(board[FOLDER].source_paths)
    assert board["partition:listed-by:server"].source_paths == (BOTH, SERVER_ONLY)
    assert [gap["code"] for gap in scope.producer_gaps if gap["scope_id"] == project] == ["input_unavailable"]


def test_a_limit_ranks_the_areas_and_counts_what_it_leaves_out(tmp_path: Path) -> None:
    files = dict(FILES)
    for number in range(300):
        files[f"suite/src/part{number:03d}.cpp"] = _code(f"Part{number}") * 60
    every = _board(tmp_path / "every", files=files)
    slices = [item for item in every.board_items if item.component_id.startswith(FOLDER)]
    assert len(slices) > 1
    assert Counter(path for item in slices for path in item.source_paths).most_common(1)[0][1] == 1
    assert {path for item in slices for path in item.source_paths} == {
        path for path in files if path.startswith("suite/src/") and path not in (CLIENT_ONLY, SERVER_ONLY)}

    limited = _board(tmp_path / "limited", files=files, max_areas=3)
    assert [item.area_id for item in limited.board_items] == [item.area_id for item in every.board_items[:3]]
    left_out = len(every.board_items) - 3
    assert any(gap["code"] == "truncated" and f"{left_out} of {left_out + 3} areas were left out by max_areas_per_run = 3" in str(gap)
               for gap in limited.producer_gaps)


@pytest.mark.parametrize("names", [("all", "core"), ("core", "all", "tool")], ids=["two-solutions", "with-other"])
def test_solutions_without_projects_leave_no_file_out(tmp_path: Path, names: tuple[str, ...]) -> None:
    board = _by_id(_board(tmp_path, components=names))
    assert set(AMBIGUOUS) <= set(board[FOLDER].source_paths)
    assert _owners(board[FOLDER]) == {"ownership-unresolved:all (all)", "ownership-unresolved:core (core)"}