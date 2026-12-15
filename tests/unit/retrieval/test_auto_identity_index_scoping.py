"""Focused unit tests for automatic identity-kind index scoping and B-tree point lookups."""
from __future__ import annotations

from pathlib import Path
import time

import pytest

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
from appsec_review.retrieval.core import (
    _preferred_indexes_for_kind,
    preferred_indexes_for_identity,
)
from appsec_review.storage import file_sha256


RUN_ID = "2026-12-14-0001"
SNAPSHOT = "target-sha256:" + "1" * 64
HEX64 = "a1b2c3d4" * 8


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        ("ast_node", ("analysis", "graph")),
        ("binary_call_site", ("binary", "build_security")),
        ("binary_function", ("binary", "build_security")),
        ("binary_import", ("binary", "build_security")),
        ("binary_string", ("binary", "build_security")),
        ("build_action", ("build_security", "compiled", "artifacts")),
        ("build_artifact", ("build_security", "artifacts", "compiled")),
        ("build_unit", ("source", "inventory", "artifacts")),
        ("call_site", ("graph", "compiled", "source", "analysis")),
        ("compile_unit", ("build_security", "compiled", "artifacts")),
        ("component", ("source", "inventory", "artifacts")),
        ("dataflow_path", ("graph", "compiled", "source", "analysis")),
        ("dependency", ("source", "inventory", "artifacts")),
        ("document", ("documents", "source")),
        ("document_section", ("documents", "source")),
        ("entry_point", ("graph", "compiled", "source", "analysis")),
        ("evidence_artifact", ("build_security", "artifacts", "compiled")),
        ("executable", ("build_security", "artifacts", "compiled")),
        ("flow_summary", ("graph", "compiled", "source", "analysis")),
        ("guard_fact", ("graph", "compiled", "source", "analysis")),
        ("ir_entity", ("compiled", "analysis", "graph")),
        ("library", ("build_security", "artifacts", "compiled")),
        ("object_file", ("build_security", "artifacts", "compiled")),
        ("precomputed_fact", ("precomputed",)),
        ("range_fact", ("graph", "compiled", "source", "analysis")),
        ("sink_site", ("graph", "compiled", "source", "analysis")),
        ("source_file", ("source", "build_security", "analysis", "inventory")),
        ("symbol", ("graph", "compiled", "source", "analysis")),
        ("tag_assignment", ("precomputed", "observations", "analysis")),
        ("tool_observation", ("observations", "build_security", "evidence")),
    ],
)
def test_preferred_indexes_for_identity_maps_supported_kinds(
    kind: str, expected: tuple[str, ...]
) -> None:
    assert _preferred_indexes_for_kind(kind) == expected
    assert preferred_indexes_for_identity(f"asr:{kind}:{HEX64}") == expected


@pytest.mark.parametrize(
    "bad_identity",
    [
        "",
        "asr:",
        f"asr:symbol:{HEX64[:63]}",
        f"asr:symbol:{HEX64}0",
        f"asr:symbol:{'A' * 64}",
        f"asr:symbol:{'g' * 64}",
        f"asr:1symbol:{HEX64}",
        f"asr:Symbol:{HEX64}",
        f"asr:symbol:{HEX64}:extra",
        f"urn:symbol:{HEX64}",
        f"asr:hotspot:{HEX64}",
        f"asr:unknown_kind:{HEX64}",
    ],
)
def test_preferred_indexes_for_identity_returns_empty_for_malformed_or_unmapped(
    bad_identity: str,
) -> None:
    assert preferred_indexes_for_identity(bad_identity) == ()
    assert preferred_indexes_for_identity(None) == ()  # type: ignore[arg-type]
    assert _preferred_indexes_for_kind(None) == ()  # type: ignore[arg-type]


def _build_shard(
    run_root: Path,
    *,
    name: str,
    shard_id: str,
    entities: list[EntityRecord],
    gap: str | None = None,
) -> IndexIdentity:
    fp = index_fingerprint(
        name=name,
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"sha256": "b" * 64}],
        tool_identity={"tool": "test", "name": name, "shard": shard_id},
        parser_identity="test-parser/1",
        normalizer_identity="test-normalizer/1",
        mapping_identity="test-mapping/1",
    )
    shard_path = run_root / "data" / "indices" / name / shard_id / f"{fp}.sqlite"
    builder = IndexBuilder(
        shard_path,
        name=name,
        fingerprint=fp,
        target_snapshot=SNAPSHOT,
        shard_id=shard_id,
        batch_size=5_000,
    )
    for entity in entities:
        builder.add_entity(entity)
    builder.add_coverage(f"{name}:{shard_id}", "partial" if gap else "complete", gap)
    sha = builder.build()
    return IndexIdentity(
        name=name,
        schema="appsec-review/retrieval-index/2",
        sha256=sha,
        fingerprint=fp,
        relative_path=shard_path.relative_to(run_root).as_posix(),
        producer={"job": f"job_test_{name}"},
        gaps=(gap,) if gap else (),
        shard_id=shard_id,
    )


def _distraction_run(
    tmp_path: Path, *, distraction_rows: int = 25_000, include_analysis_duplicate: bool = False
) -> tuple[Path, Path, str, dict[str, str]]:
    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    source_file = target / "src" / "handler.c"
    source_bytes = b"int parse_packet(const char *buf) { return buf != 0; }\n"
    source_file.write_bytes(source_bytes)
    source_sha = file_sha256(source_file)
    loc = SourceLocation(
        SNAPSHOT, "src/handler.c", source_sha, 0, len(source_bytes), 1, 1, 1, 1,
        {"native": "src/handler.c:1"}, "exact", 1.0,
    )

    ids = {
        "source_file": LogicalIdentity.derive(
            EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "src/handler.c"}
        ).value,
        "symbol": LogicalIdentity.derive(
            EntityKind.SYMBOL, SNAPSHOT, {"name": "parse_packet"}
        ).value,
        "sink_site": LogicalIdentity.derive(
            EntityKind.SINK_SITE, SNAPSHOT, {"sink": "memcpy:1"}
        ).value,
        "binary_function": LogicalIdentity.derive(
            EntityKind.BINARY_FUNCTION, SNAPSHOT, {"addr": "0x401000"}
        ).value,
        "fallback_symbol": LogicalIdentity.derive(
            EntityKind.SYMBOL, SNAPSHOT, {"name": "inventory_only_symbol"}
        ).value,
        "missing_symbol": LogicalIdentity.derive(
            EntityKind.SYMBOL, SNAPSHOT, {"name": "absent_everywhere"}
        ).value,
        "last_observation": f"asr:tool_observation:{distraction_rows - 1:064x}",
    }

    distraction_entities = [
        EntityRecord(
            LogicalIdentity(EntityKind.TOOL_OBSERVATION, f"asr:tool_observation:{idx:064x}"),
            f"obs:{idx}",
            f"rule-{idx % 16}",
            "distraction observation",
            {"ordinal": idx},
        )
        for idx in range(distraction_rows)
    ]

    shards = [
        _build_shard(
            run_root,
            name="source",
            shard_id="default",
            entities=[
                EntityRecord(
                    LogicalIdentity.parse(ids["source_file"]),
                    "src/handler.c",
                    "src/handler.c",
                    source_bytes.decode("utf-8"),
                    {"language": "C"},
                    loc,
                )
            ],
        ),
        _build_shard(
            run_root,
            name="graph",
            shard_id="default",
            entities=[
                EntityRecord(
                    LogicalIdentity.parse(ids["symbol"]),
                    "parse_packet",
                    "parse_packet",
                    "int parse_packet",
                    {"role": "function", "tier": "graph"},
                    loc,
                ),
                EntityRecord(
                    LogicalIdentity.parse(ids["sink_site"]),
                    "memcpy:1",
                    "memcpy",
                    "memcpy sink",
                    {"sink_kind": "memory_copy"},
                    loc,
                ),
            ],
        ),
        _build_shard(
            run_root,
            name="binary",
            shard_id="default",
            entities=[
                EntityRecord(
                    LogicalIdentity.parse(ids["binary_function"]),
                    "0x401000",
                    "sub_401000",
                    "decompiled function",
                    {"address": "0x401000"},
                )
            ],
        ),
        _build_shard(
            run_root,
            name="inventory",
            shard_id="default",
            entities=[
                EntityRecord(
                    LogicalIdentity.parse(ids["fallback_symbol"]),
                    "inventory_only_symbol",
                    "inventory_only_symbol",
                    "fallback symbol in inventory",
                    {"origin": "inventory"},
                )
            ],
        ),
        _build_shard(
            run_root,
            name="observations",
            shard_id="distraction",
            entities=distraction_entities,
            gap="distraction scanner partial",
        ),
    ]
    if include_analysis_duplicate:
        shards.append(
            _build_shard(
                run_root,
                name="analysis",
                shard_id="default",
                entities=[
                    EntityRecord(
                        LogicalIdentity.parse(ids["symbol"]),
                        "parse_packet",
                        "parse_packet",
                        "analysis copy",
                        {"role": "function", "tier": "analysis"},
                        loc,
                    )
                ],
            )
        )
    manifest_path = run_root / "data" / "indices" / "manifests" / "scoping.json"
    write_manifest(
        manifest_path,
        run_id=RUN_ID,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=shards,
    )
    manifest_sha = file_sha256(manifest_path)
    return runs, manifest_path, manifest_sha, ids


def test_unscoped_find_scopes_to_preferred_indexes_and_avoids_distraction_table_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs, manifest_path, manifest_sha, ids = _distraction_run(tmp_path, distraction_rows=25_000)
    core = RetrievalCore(
        runs, RUN_ID, manifest_path=manifest_path, manifest_sha256=manifest_sha
    )

    obs_statements: list[str] = []
    original_db = core._database

    def traced_db(identity, deadline, **kwargs):
        db = original_db(identity, deadline, **kwargs)
        if identity["name"] == "observations":
            db.set_trace_callback(obs_statements.append)
        return db

    monkeypatch.setattr(core, "_database", traced_db)

    expected_index_by_key = (
        ("symbol", "graph"),
        ("sink_site", "graph"),
        ("source_file", "source"),
        ("binary_function", "binary"),
    )
    for key, expected_index in expected_index_by_key:
        started = time.perf_counter()
        response = core.find(identity=ids[key], limit=1)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        assert elapsed_ms < 100.0, f"{key} lookup took {elapsed_ms:.2f}ms"
        assert len(response["results"]) == 1
        assert response["results"][0]["identity"] == ids[key]
        assert response["results"][0]["index"] == expected_index
        assert "observations/distraction: distraction scanner partial" in response["coverage_gaps"]

    assert core._routes["observations"].by_identity is None
    assert not any("FROM entities" in sql for sql in obs_statements)

    # Direct point lookups into or across the 25,000-row observations shard use the
    # PRIMARY KEY(identity) B-tree rather than materializing a 25,000-entry route map.
    started = time.perf_counter()
    obs_hit = core.find(identity=ids["last_observation"], limit=1)
    obs_elapsed_ms = (time.perf_counter() - started) * 1000.0
    assert obs_elapsed_ms < 100.0, f"observations B-tree lookup took {obs_elapsed_ms:.2f}ms"
    assert [row["identity"] for row in obs_hit["results"]] == [ids["last_observation"]]
    assert core._routes["observations"].by_identity is None
    assert not any("SELECT identity FROM entities" in sql for sql in obs_statements)

    started = time.perf_counter()
    miss = core.find(identity=ids["missing_symbol"], limit=1)
    miss_elapsed_ms = (time.perf_counter() - started) * 1000.0
    assert miss_elapsed_ms < 100.0, f"missing symbol lookup took {miss_elapsed_ms:.2f}ms"
    assert miss["results"] == []
    assert core._routes["observations"].by_identity is None
    assert not any("SELECT identity FROM entities" in sql for sql in obs_statements)


def test_unscoped_find_falls_back_to_non_preferred_index_and_honors_explicit_indexes(
    tmp_path: Path,
) -> None:
    runs, manifest_path, manifest_sha, ids = _distraction_run(
        tmp_path, distraction_rows=100, include_analysis_duplicate=True
    )
    core = RetrievalCore(
        runs, RUN_ID, manifest_path=manifest_path, manifest_sha256=manifest_sha
    )

    # Explicit indexes=("observations",) strictly honors the caller's filter and never probes graph.
    explicit = core.find(identity=ids["symbol"], indexes=("observations",), limit=1)
    assert explicit["results"] == []
    assert core._routes["graph"].by_identity is None

    # Preferred index order ("graph" before alphabetically-earlier "analysis") wins when indexes=None,
    # without building routes on "analysis".
    primary = core.find(identity=ids["symbol"], limit=1)
    assert primary["results"][0]["index"] == "graph"
    assert primary["results"][0]["payload"]["tier"] == "graph"
    assert core._routes["analysis"].by_identity is None

    # Batch resolve_identities with indexes=None also scopes to preferred indexes first.
    batched = core.resolve_identities((ids["symbol"], ids["source_file"]))
    assert batched[ids["symbol"]]["results"][0]["index"] == "graph"
    assert batched[ids["source_file"]]["results"][0]["index"] == "source"
    assert core._routes["analysis"].by_identity is None

    # Fallback: an asr:symbol:<hex> stored in non-preferred "inventory" is still resolved when indexes=None.
    fallback = core.find(identity=ids["fallback_symbol"], limit=1)
    assert len(fallback["results"]) == 1
    assert fallback["results"][0]["identity"] == ids["fallback_symbol"]
    assert fallback["results"][0]["index"] == "inventory"