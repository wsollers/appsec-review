"""Focused unit regressions for Wave-19 Chunk 58 (B7 split C header macros & supply-chain admissibility, B8 CWE-113 HTTP framing & CWE-aware smoke scoring)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any

import pytest

from appsec_review.jobs.job_dependency_intelligence.discovery import discover_native_dependencies
from appsec_review.jobs.job_dependency_intelligence.investigation import investigate_native_metadata
from appsec_review.jobs.job_dependency_intelligence.native_advisories import LookupBounds, select_components
from appsec_review.jobs.job_dependency_intelligence.native_inference_contracts import (
    METADATA_SCHEMA,
    PLAN_SCHEMA,
    NativeInferenceBounds,
)
from appsec_review.jobs.job_dependency_intelligence.native_sbom_contracts import NativeBounds
from appsec_review.jobs.job_dependency_intelligence.resolution import normalize_dependencies
from appsec_review.reporting.smoke_benchmark import keyed_counts
from appsec_review.reporting.smoke_effectiveness import build_smoke_effectiveness
from appsec_review.reporting.smoke_score import (
    DOSSIER_JOB,
    GATE_JOB,
    GRAPH_JOB,
    REPORT_JOB,
    REVIEW_JOB,
    cwes_compatible,
    load_answer_key,
    score_run,
    validate_document,
)
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind as IndexRelation,
    RelationRecord,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.review import obligations
from appsec_review.review.adjudication import DecidingRow, adjudicate
from appsec_review.review.claims import normalize_claim
from appsec_review.review.evidence import (
    CWE113_HTTP_FRAMING_REASON,
    has_http_header_framing,
    is_build_or_dependency_manifest_path,
    resolve_relation,
    resolve_warranted_relation,
    satisfies,
)
from appsec_review.review.independence import ActorRecord, verify_independence
from appsec_review.review.models import (
    Admissibility,
    ClaimState,
    EvidenceRelation,
    Lane,
    Predicate,
    RelationKind,
    SecurityPredicate,
)
from appsec_review.review.obligations import (
    ObligationFamily,
    obligation_family,
    required_predicates_for,
)
from appsec_review.storage import file_sha256

SNAPSHOT = "a" * 64
COMMIT_SHA = "4" * 40
ATTEMPT = "attempt_0001"
NATIVE_BOUNDS = NativeBounds(100, 100, 100, 262144, 8388608, 100, 1000, 100, 4096, 512)
INFERENCE_BOUNDS = NativeInferenceBounds()


def _native_catalog(sources: dict[str, str]) -> tuple[list[dict[str, Any]], Any]:
    upstream = {"path": "data/catalog.json", "sha256": "1" * 64, "size_bytes": 64}
    encoded = {rel: text.encode("utf-8") for rel, text in sorted(sources.items())}
    files = [
        {
            "domain": "target",
            "root_id": "target",
            "path": rel,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw),
            "upstream": dict(upstream),
            "backing": None,
        }
        for rel, raw in sorted(encoded.items())
    ]
    return files, lambda rec, limit: encoded[rec["path"]][:limit]


@pytest.mark.parametrize(
    ("rel_path", "header_text", "expected_name", "expected_version"),
    [
        (
            "third_party/lz4/lz4.h",
            (
                "#ifndef LZ4_VERSION_H\n"
                "#define LZ4_VERSION_H\n"
                "#define LZ4_VERSION_MAJOR    1\n"
                "#define LZ4_VERSION_MINOR    9\n"
                "#define LZ4_VERSION_RELEASE  3\n"
                "#define LZ4_VERSION_NUMBER (LZ4_VERSION_MAJOR *100*100 + LZ4_VERSION_MINOR *100 + LZ4_VERSION_RELEASE)\n"
                "#define LZ4_LIB_VERSION LZ4_VERSION_MAJOR.LZ4_VERSION_MINOR.LZ4_VERSION_RELEASE\n"
                "#define LZ4_QUOTE(str) #str\n"
                "#define LZ4_EXPAND_AND_QUOTE(str) LZ4_QUOTE(str)\n"
                "#define LZ4_VERSION_STRING LZ4_EXPAND_AND_QUOTE(LZ4_LIB_VERSION)\n"
                "#define LZ4_VERSION LZ4_EXPAND_AND_QUOTE(LZ4_LIB_VERSION)\n"
                "#endif\n"
            ),
            "lz4",
            "1.9.3",
        ),
        (
            "third_party/mylib/mylib_ver.h",
            (
                "#ifndef MYLIB_VER_H_\n"
                "#define MYLIB_VER_H_\n"
                "#define MYLIB_VER_MAJOR (2)\n"
                "#define MYLIB_VER_MINOR (4)\n"
                "#define MYLIB_VER_REVISION (7)\n"
                "#endif\n"
            ),
            "mylib",
            "2.4.7",
        ),
        (
            "third_party/codec/codec.h",
            (
                "#ifndef CODEC_H\n"
                "#define CODEC_H\n"
                "#define CODEC_VERSION_MAJOR 3\n"
                "#define CODEC_VERSION_MINOR 1\n"
                "#define CODEC_VERSION_SUBMINOR 8\n"
                "#endif\n"
            ),
            "codec",
            "3.1.8",
        ),
        (
            "third_party/curl/include/curl/curlver.h",
            (
                "#ifndef CURLINC_CURLVER_H\n"
                "#define CURLINC_CURLVER_H\n"
                "#define LIBCURL_VERSION_MAJOR 7\n"
                "#define LIBCURL_VERSION_MINOR 88\n"
                "#define LIBCURL_VERSION_PATCH 1\n"
                "#endif\n"
            ),
            "libcurl",
            "7.88.1",
        ),
    ],
    ids=["lz4-release-tuple", "ver-revision-tuple", "version-subminor-tuple", "libcurl-patch-tuple"],
)
def test_b7_split_c_header_version_macros_extract_and_corroborate_release(
    rel_path: str,
    header_text: str,
    expected_name: str,
    expected_version: str,
) -> None:
    readme_only = f"{rel_path.rsplit('/', 1)[0]}/README.md"
    sources = {rel_path: header_text, readme_only: "Bundled native C library.\n"}
    files, reader = _native_catalog(sources)
    disc = discover_native_dependencies(
        source_fingerprint=SNAPSHOT,
        files=files,
        invocations=[],
        artifacts=[],
        read_file=reader,
        bounds=NATIVE_BOUNDS,
    )
    cand = next(c for c in disc["candidates"] if c["native_name"] == expected_name)
    assert cand["release"]["value"] == expected_version

    def propose_readme_only(stage: str, payload: dict[str, Any]) -> dict[str, Any]:
        if stage == "plan":
            chosen = [readme_only] if readme_only in payload["available_files"] else payload["available_files"][:1]
            return {
                "schema": PLAN_SCHEMA,
                "candidate_id": payload["candidate_id"],
                "files": chosen,
                "version_patterns": ["version"],
            }
        return {"schema": METADATA_SCHEMA, "candidate_id": payload["candidate_id"], "claims": []}

    inv = investigate_native_metadata(
        disc,
        files,
        read_file=reader,
        propose=propose_readme_only,
        bounds=INFERENCE_BOUNDS,
    )
    inv_cand = next(c for c in inv["discovery"]["candidates"] if c["native_name"] == expected_name)
    assert inv_cand["release"]["status"] == "corroborated"
    assert inv_cand["release"]["value"] == expected_version
    assert inv_cand["purl"] == f"pkg:generic/{expected_name}@{expected_version}"

    deps, norm_gaps = normalize_dependencies(
        [],
        [],
        inv["discovery"]["candidates"],
        supported_hosts=("github.com",),
        max_dependencies=16,
    )
    assert norm_gaps == []
    components, comp_gaps, lookup_gaps = select_components(deps, LookupBounds(16, 16, 16))
    assert comp_gaps == [] and lookup_gaps == []
    assert [(c.name, c.version) for c in components] == [(expected_name, expected_version)]


def test_b7_single_version_string_macro_takes_precedence_over_split_tuple_in_same_header() -> None:
    sources = {
        "third_party/libpng/png.h": (
            "#ifndef PNG_H\n"
            "#define PNG_H\n"
            '#define PNG_LIBPNG_VER_STRING "1.6.37"\n'
            "#define PNG_LIBPNG_VER_SONUM 16\n"
            "#define PNG_LIBPNG_VER_MAJOR 1\n"
            "#define PNG_LIBPNG_VER_MINOR 6\n"
            "#define PNG_LIBPNG_VER_RELEASE 37\n"
            "#endif\n"
        ),
        "third_party/openssl/opensslv.h": (
            "#ifndef OPENSSL_OPENSSLV_H\n"
            "#define OPENSSL_OPENSSLV_H\n"
            "#define OPENSSL_VERSION_MAJOR 3\n"
            "#define OPENSSL_VERSION_MINOR 0\n"
            "#define OPENSSL_VERSION_PATCH 1\n"
            '#define OPENSSL_VERSION_STR "3.0.1-alpha1"\n'
            "#endif\n"
        ),
    }
    files, reader = _native_catalog(sources)
    disc = discover_native_dependencies(
        source_fingerprint=SNAPSHOT,
        files=files,
        invocations=[],
        artifacts=[],
        read_file=reader,
        bounds=NATIVE_BOUNDS,
    )
    by_name = {c["native_name"]: c for c in disc["candidates"]}
    assert set(by_name) == {"libpng", "openssl"}
    assert by_name["libpng"]["release"]["value"] == "1.6.37"
    assert by_name["libpng"]["release"]["status"] == "corroborated"
    assert by_name["openssl"]["release"]["value"] == "3.0.1-alpha1"
    assert by_name["openssl"]["release"]["status"] == "corroborated"
    assert not any(g["kind"] in {"identity_conflict", "version_conflict"} for g in disc["gaps"])


def _build_supply_chain_and_cwe113_core(tmp_path: Path) -> tuple[RetrievalCore, dict[str, str]]:
    run_id = "2026-12-15-0058"
    runs_dir = tmp_path / "runs"
    run_root = runs_dir / run_id
    target_root = tmp_path / "target"

    files_content = {
        "CMakeLists.txt": (
            "cmake_minimum_required(VERSION 3.20)\n"
            "add_library(lz4 STATIC third_party/lz4/lz4.c)\n"
            "target_link_libraries(gateway PRIVATE lz4)\n"
        ),
        "Cargo.toml": '[package]\nname = "gateway"\n[dependencies]\nlz4_flex = "0.9.0"\n',
        "third_party/lz4/lz4.h": "#define LZ4_VERSION_MAJOR 1\n#define LZ4_VERSION_MINOR 9\n#define LZ4_VERSION_RELEASE 3\n",
        "src/wire_proto.cpp": (
            "void send_wire_reply(int fd, const char* token) {\n"
            "    char frame[256];\n"
            '    int n = snprintf(frame, sizeof(frame), "FRAME %s\\r\\n", token);\n'
            "    send(fd, frame, n, 0);\n"
            "}\n"
        ),
        "src/http_redirect.cpp": (
            "void send_http_redirect(int fd, const char* target) {\n"
            "    char hdr[512];\n"
            '    int n = snprintf(hdr, sizeof(hdr), "HTTP/1.1 302 Found\\r\\nLocation: %s\\r\\n\\r\\n", target);\n'
            "    send(fd, hdr, n, 0);\n"
            "}\n"
        ),
    }

    locs: dict[str, SourceLocation] = {}
    for rel, content in files_content.items():
        fpath = target_root / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(content, encoding="utf-8")
        sha = file_sha256(fpath)
        line_count = max(1, len(content.splitlines()))
        locs[rel] = SourceLocation(
            SNAPSHOT, rel, sha, 0, max(0, fpath.stat().st_size - 1), 1, line_count, 1, 1, {}, "fixture-exact", 1.0, False
        )

    identities: list[IndexIdentity] = []

    def add_index(
        index_name: str,
        shard_id: str,
        entities: list[EntityRecord],
        relations: list[RelationRecord] = (),
    ) -> None:
        fp = index_fingerprint(
            name=index_name,
            target_snapshot=SNAPSHOT,
            producer_artifacts=[{"sha256": "2" * 64}],
            tool_identity={"tool": f"fixture-{index_name}-{shard_id}"},
            parser_identity="p/1",
            normalizer_identity="n/1",
            mapping_identity="m/1",
        )
        db_path = run_root / "data" / "indices" / index_name / f"{shard_id}.sqlite"
        builder = IndexBuilder(db_path, name=index_name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for ent in entities:
            builder.add_entity(ent)
        for rel in relations:
            builder.add_relation(rel)
        builder.add_coverage(f"{index_name}:{shard_id}", "complete", None)
        sha = builder.build()
        identities.append(
            IndexIdentity(
                index_name,
                "appsec-review/retrieval-index/2",
                sha,
                fp,
                db_path.relative_to(run_root).as_posix(),
                {"fixture": index_name},
                (),
                shard_id,
            )
        )

    cmake_file_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "CMakeLists.txt"})
    cargo_span_id = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, SNAPSHOT, {"path": "Cargo.toml", "lines": "1-4"})
    lz4_hdr_file_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "third_party/lz4/lz4.h"})
    wire_file_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "src/wire_proto.cpp"})
    wire_span_id = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, SNAPSHOT, {"path": "src/wire_proto.cpp", "lines": "1-5"})
    http_span_id = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, SNAPSHOT, {"path": "src/http_redirect.cpp", "lines": "1-5"})
    build_act_id = LogicalIdentity.derive(EntityKind.BUILD_ACTION, SNAPSHOT, {"cmd": "cc gateway lz4"})
    pkg_id = LogicalIdentity.derive(EntityKind.PACKAGE, SNAPSHOT, {"purl": "pkg:generic/lz4@1.9.3"})
    inv_dep_id = LogicalIdentity.derive(
        EntityKind.DEPENDENCY_PACKAGE,
        SNAPSHOT,
        {"dependency_id": "dependency-lz4", "name": "lz4", "version": "1.9.3"},
    )
    ref_dep_id = LogicalIdentity.derive(
        EntityKind.DEPENDENCY_PACKAGE,
        SNAPSHOT,
        {"name": "lz4", "version": "1.9.3", "purl": None},
    )
    adv_obs_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"obs": "cve-bin-tool:CVE-2021-3520"})
    adv_art_id = LogicalIdentity.derive(EntityKind.EVIDENCE_ARTIFACT, SNAPSHOT, {"art": "native-advisory-lookup.json"})

    add_index(
        "source",
        "default",
        [
            EntityRecord(cmake_file_id, "CMakeLists.txt", "CMakeLists.txt", "CMakeLists.txt", {"language": "CMake"}, locs["CMakeLists.txt"]),
            EntityRecord(cargo_span_id, "Cargo.toml:1-4", "Cargo.toml", "lz4_flex = 0.9.0", {}, locs["Cargo.toml"]),
            EntityRecord(lz4_hdr_file_id, "third_party/lz4/lz4.h", "lz4.h", "lz4.h", {"language": "C"}, locs["third_party/lz4/lz4.h"]),
            EntityRecord(wire_file_id, "src/wire_proto.cpp", "wire_proto.cpp", "wire_proto.cpp", {"language": "C++"}, locs["src/wire_proto.cpp"]),
            EntityRecord(wire_span_id, "wire_proto.cpp:1-5", "send_wire_reply", "send_wire_reply", {}, locs["src/wire_proto.cpp"]),
            EntityRecord(http_span_id, "http_redirect.cpp:1-5", "send_http_redirect", "send_http_redirect", {}, locs["src/http_redirect.cpp"]),
            EntityRecord(build_act_id, "build:gateway", "link gateway", "c++ gateway.o liblz4.a", {"argv": ["c++", "gateway.o", "liblz4.a"]}),
            EntityRecord(pkg_id, "pkg:lz4", "lz4", "lz4 1.9.3", {"name": "lz4", "version": "1.9.3"}),
        ],
    )
    add_index(
        "inventory",
        "dependency-intelligence",
        [
            EntityRecord(
                inv_dep_id,
                "dependency-lz4",
                "lz4",
                "dependency lz4 1.9.3",
                {
                    "dependency_id": "dependency-lz4",
                    "name": "lz4",
                    "version": "1.9.3",
                    "purl": "pkg:generic/lz4@1.9.3",
                    "package_root": "third_party/lz4",
                },
            )
        ],
    )
    add_index(
        "links",
        "dependency-advisories",
        [EntityRecord(ref_dep_id, "ref-lz4", "lz4", "lz4 1.9.3", {"name": "lz4", "version": "1.9.3"})],
    )
    add_index(
        "observations",
        "native-advisory",
        [
            EntityRecord(
                adv_obs_id,
                "cve-bin-tool:CVE-2021-3520",
                "CVE-2021-3520",
                "lz4 1.9.3 CVE-2021-3520",
                {
                    "tool_id": "native-advisory-lookup",
                    "scanner_identity": "native-advisory-lookup/1",
                    "rule_id": "CVE-2021-3520",
                    "advisory_id": "CVE-2021-3520",
                    "package_name": "lz4",
                    "package_version": "1.9.3",
                    "observation": {
                        "matches": [
                            {
                                "artifact": {"name": "lz4", "version": "1.9.3", "purl": "pkg:generic/lz4@1.9.3"},
                                "vulnerability": {"id": "CVE-2021-3520", "severity": "critical"},
                            }
                        ]
                    },
                },
            ),
            EntityRecord(adv_art_id, "art-1", "native-advisory-lookup.json", "artifact", {"sha256": "3" * 64}),
        ],
        [RelationRecord(IndexRelation.DERIVED_FROM, adv_obs_id.value, adv_art_id.value, True, 1.0)],
    )

    manifest_path = run_root / "data" / "manifest.json"
    write_manifest(
        manifest_path,
        run_id=run_id,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=identities,
    )
    core = RetrievalCore(runs_dir, run_id, manifest_path=manifest_path, manifest_sha256=file_sha256(manifest_path))
    return core, {
        "cmake_file": cmake_file_id.value,
        "cargo_span": cargo_span_id.value,
        "lz4_hdr_file": lz4_hdr_file_id.value,
        "wire_file": wire_file_id.value,
        "wire_span": wire_span_id.value,
        "http_span": http_span_id.value,
        "build_act": build_act_id.value,
        "pkg": pkg_id.value,
        "inv_dep": inv_dep_id.value,
        "ref_dep": ref_dep_id.value,
        "adv_obs": adv_obs_id.value,
    }


def test_b7_supply_chain_admits_bundled_dependency_and_build_manifest_without_runtime_call_path(
    tmp_path: Path,
) -> None:
    core, ids = _build_supply_chain_and_cwe113_core(tmp_path)
    assert is_build_or_dependency_manifest_path("CMakeLists.txt") is True
    assert is_build_or_dependency_manifest_path("sub/Cargo.toml") is True
    assert is_build_or_dependency_manifest_path("web/package.json") is True
    assert is_build_or_dependency_manifest_path("svc/go.mod") is True
    assert is_build_or_dependency_manifest_path("src/wire_proto.cpp") is False

    assert obligation_family("memory_corruption", "CWE-1395") is ObligationFamily.SUPPLY_CHAIN
    assert obligation_family("supply_chain_compromise", "CWE-787") is ObligationFamily.SUPPLY_CHAIN
    assert obligations.POLICY_SHA256 == obligations.sha256_hex(obligations._policy_document())

    claim = normalize_claim(
        lane=Lane.LEAD,
        package_id="finding_lead-lz4",
        affected_entities=[ids["adv_obs"], ids["cmake_file"]],
        weakness_cwe="CWE-1395",
        security_predicate=SecurityPredicate.SUPPLY_CHAIN_COMPROMISE.value,
        preconditions=[],
        statement="Gateway links vulnerable bundled LZ4 1.9.3 (CVE-2021-3520) via CMakeLists.txt; first-party call path not yet exercised (VEX under_investigation).",
        accepted_cwe_ids={"CWE-1395"},
        origin_cell_ids=("cell-" + "1" * 64,),
    ).claim
    assert required_predicates_for(claim) == frozenset({
        Predicate.AFFECTED_CONSTRUCT,
        Predicate.CONFIGURATION_ENABLES,
    })

    red_receipt = "a" * 64
    ver_receipt = "b" * 64
    red_actor = ActorRecord("actor-" + "1" * 64, "copilot-sdk", "gemini-4-carbon", "conv-red")
    ver_actor = ActorRecord("actor-" + "2" * 64, "copilot-sdk", "gpt-6.3-astra", "conv-ver")

    red_ac = resolve_relation(
        core,
        claim_id=claim.claim_id,
        predicate=Predicate.AFFECTED_CONSTRUCT,
        kind=RelationKind.SUPPORTS,
        entity_id=ids["adv_obs"],
        producing_cell_id="cell-" + "1" * 64,
        retrieval_receipt_sha256=red_receipt,
    )
    red_cfg = resolve_relation(
        core,
        claim_id=claim.claim_id,
        predicate=Predicate.CONFIGURATION_ENABLES,
        kind=RelationKind.SUPPORTS,
        entity_id=ids["cmake_file"],
        producing_cell_id="cell-" + "1" * 64,
        retrieval_receipt_sha256=red_receipt,
    )
    ver_ac = resolve_relation(
        core,
        claim_id=claim.claim_id,
        predicate=Predicate.AFFECTED_CONSTRUCT,
        kind=RelationKind.SUPPORTS,
        entity_id=ids["inv_dep"],
        producing_cell_id="cell-" + "2" * 64,
        retrieval_receipt_sha256=ver_receipt,
    )
    ver_cfg = resolve_relation(
        core,
        claim_id=claim.claim_id,
        predicate=Predicate.CONFIGURATION_ENABLES,
        kind=RelationKind.SUPPORTS,
        entity_id=ids["cargo_span"],
        producing_cell_id="cell-" + "2" * 64,
        retrieval_receipt_sha256=ver_receipt,
    )
    for rel in (red_ac, red_cfg, ver_ac, ver_cfg):
        assert isinstance(rel, EvidenceRelation) and satisfies(rel)

    ref_rel = resolve_relation(
        core,
        claim_id=claim.claim_id,
        predicate=Predicate.AFFECTED_CONSTRUCT,
        kind=RelationKind.SUPPORTS,
        entity_id=ids["ref_dep"],
        producing_cell_id="cell-" + "2" * 64,
        retrieval_receipt_sha256=ver_receipt,
    )
    ordinary_src_cfg = resolve_relation(
        core,
        claim_id=claim.claim_id,
        predicate=Predicate.CONFIGURATION_ENABLES,
        kind=RelationKind.SUPPORTS,
        entity_id=ids["wire_file"],
        producing_cell_id="cell-" + "2" * 64,
        retrieval_receipt_sha256=ver_receipt,
    )
    assert isinstance(ref_rel, EvidenceRelation) and ref_rel.admissibility is Admissibility.INDIRECT
    assert isinstance(ordinary_src_cfg, EvidenceRelation) and ordinary_src_cfg.admissibility is Admissibility.INDIRECT

    ind_ok, ind_gaps = verify_independence(
        ver_actor,
        [red_actor],
        b'{"verified":true}',
        ["Gateway links vulnerable bundled LZ4"],
        [ver_ac, ver_cfg],
        required_predicates_for(claim),
        {ver_receipt},
        claim_id=claim.claim_id,
    )
    assert ind_ok is True and ind_gaps == []
    decision = adjudicate(claim, [red_ac, red_cfg, ver_ac, ver_cfg], ind_ok, set(ids.values()), ())
    assert decision.state is ClaimState.CONFIRMED
    assert decision.deciding_row is DecidingRow.CONFIRMED


def test_b8_cwe113_requires_http_header_framing_and_blocks_raw_socket_line_protocols(
    tmp_path: Path,
) -> None:
    core, ids = _build_supply_chain_and_cwe113_core(tmp_path)
    assert has_http_header_framing({"name": "send_wire_reply"}, 'snprintf(frame, sizeof(frame), "FRAME %s\\r\\n", token);\nsend(fd, frame, n, 0);') is False
    assert has_http_header_framing({"name": "send_http_redirect"}, 'snprintf(hdr, sizeof(hdr), "HTTP/1.1 302 Found\\r\\nLocation: %s\\r\\n\\r\\n", target);') is True

    raw_cwe113_claim = normalize_claim(
        lane=Lane.HUNT,
        package_id="hunt-wire",
        affected_entities=[ids["wire_span"]],
        weakness_cwe="CWE-113",
        security_predicate=SecurityPredicate.INJECTION.value,
        preconditions=["attacker_controls_request_field"],
        statement="send_wire_reply formats CRLF-delimited TCP wire frame without stripping newlines.",
        accepted_cwe_ids={"CWE-113"},
    ).claim
    raw_rel = resolve_relation(
        core,
        claim_id=raw_cwe113_claim.claim_id,
        predicate=Predicate.AFFECTED_CONSTRUCT,
        kind=RelationKind.SUPPORTS,
        entity_id=ids["wire_span"],
        producing_cell_id="cell-" + "3" * 64,
        retrieval_receipt_sha256="c" * 64,
        claim=raw_cwe113_claim,
    )
    assert isinstance(raw_rel, EvidenceRelation)
    assert raw_rel.kind is RelationKind.QUALIFIES
    assert raw_rel.admissibility is Admissibility.ANALYST_ASSESSED
    assert raw_rel.reason == CWE113_HTTP_FRAMING_REASON
    assert not satisfies(raw_rel)

    warranted = resolve_warranted_relation(
        core,
        claim=raw_cwe113_claim,
        predicate=Predicate.AFFECTED_CONSTRUCT,
        kind=RelationKind.SUPPORTS,
        entity_id=ids["wire_span"],
        producing_cell_id="cell-" + "3" * 64,
        retrieval_receipt_sha256="c" * 64,
    )
    assert not isinstance(warranted, tuple) or warranted[0].kind is RelationKind.QUALIFIES

    http_cwe113_claim = normalize_claim(
        lane=Lane.HUNT,
        package_id="hunt-http",
        affected_entities=[ids["http_span"]],
        weakness_cwe="CWE-113",
        security_predicate=SecurityPredicate.INJECTION.value,
        preconditions=["attacker_controls_request_field"],
        statement="send_http_redirect interpolates target directly into HTTP Location header.",
        accepted_cwe_ids={"CWE-113"},
    ).claim
    http_rel = resolve_relation(
        core,
        claim_id=http_cwe113_claim.claim_id,
        predicate=Predicate.AFFECTED_CONSTRUCT,
        kind=RelationKind.SUPPORTS,
        entity_id=ids["http_span"],
        producing_cell_id="cell-" + "4" * 64,
        retrieval_receipt_sha256="d" * 64,
        claim=http_cwe113_claim,
    )
    assert isinstance(http_rel, EvidenceRelation)
    assert http_rel.kind is RelationKind.SUPPORTS
    assert http_rel.admissibility is Admissibility.DIRECT
    assert satisfies(http_rel)


def _write_json(path: Path, value: Any) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(value, sort_keys=True).encode("utf-8")
    path.write_bytes(raw)
    return {"path": None, "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw)}


def _write_shard(path: Path, rows: list[tuple[Any, ...]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(
        """
        PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;
        CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE entities(identity TEXT PRIMARY KEY, kind TEXT NOT NULL, native_id TEXT NOT NULL,
            name TEXT NOT NULL, text TEXT NOT NULL, payload_json TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE locations(location_id TEXT NOT NULL, entity_id TEXT PRIMARY KEY, target_snapshot TEXT NOT NULL,
            path TEXT NOT NULL, file_sha256 TEXT NOT NULL, start_byte INTEGER NOT NULL, end_byte INTEGER NOT NULL,
            start_line INTEGER NOT NULL, end_line INTEGER NOT NULL, start_column INTEGER NOT NULL,
            end_column INTEGER NOT NULL, producer_location_json TEXT NOT NULL, mapping_method TEXT NOT NULL,
            confidence REAL NOT NULL, ambiguous INTEGER NOT NULL) WITHOUT ROWID;
        CREATE TABLE relations(relation_id TEXT PRIMARY KEY, kind TEXT NOT NULL, source_id TEXT NOT NULL,
            target_id TEXT NOT NULL, exact INTEGER NOT NULL, confidence REAL NOT NULL, ambiguity TEXT,
            payload_json TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE coverage(area TEXT NOT NULL, status TEXT NOT NULL, gap TEXT, PRIMARY KEY(area, status, gap));
        """
    )
    for identity, kind, native_id, name, payload, location in rows:
        con.execute("INSERT INTO entities VALUES (?,?,?,?,?,?)", (identity, kind, native_id, name, "", json.dumps(payload)))
        if location is not None:
            file_path, start, end = location
            con.execute(
                "INSERT INTO locations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    f"loc:{hashlib.sha256(identity.encode()).hexdigest()}",
                    identity,
                    SNAPSHOT,
                    file_path,
                    hashlib.sha256(file_path.encode()).hexdigest(),
                    0,
                    1,
                    start,
                    end,
                    1,
                    1,
                    "{}",
                    "fixture-exact",
                    1.0,
                    0,
                ),
            )
    con.execute("INSERT INTO coverage VALUES ('fixture', 'complete', NULL)")
    con.execute("INSERT INTO metadata VALUES ('target_snapshot', ?)", (SNAPSHOT,))
    con.commit()
    con.close()


def _handoff(run: Path, job: str, outputs: dict[str, str], *, steps: tuple[str, ...] = ("publish",)) -> Path:
    attempt = run / "data" / "jobs" / job / "attempts" / ATTEMPT
    outcomes_ref = _write_json(
        attempt / "outcomes.json",
        {"schema": "appsec-review/job-outcomes/1", "job_id": job, "attempt_id": ATTEMPT, "gaps": []},
    )
    outcomes_ref["path"] = f"data/jobs/{job}/attempts/{ATTEMPT}/outcomes.json"
    ref = _write_json(
        attempt / "handoff.json",
        {
            "schema": "appsec-review/job-handoff/2",
            "run_id": run.name,
            "job_id": job,
            "attempt_id": ATTEMPT,
            "status": "ACCEPTED",
            "completion_status": "SUCCEEDED",
            "execution_status": "SUCCEEDED",
            "terminal_status": "succeeded",
            "started_at": "2026-12-15T01:00:00+00:00",
            "completed_at": "2026-12-15T01:01:00+00:00",
            "coverage": {"disposition": "complete", "gap_count": 0},
            "outcomes": outcomes_ref,
            "outputs": {u: {"terminal_status": st} for u, st in outputs.items()},
        },
    )
    _write_json(
        run / "data" / "jobs" / job / "latest.json",
        {
            "schema": "appsec-review/latest-handoff/1",
            "attempt_id": ATTEMPT,
            "handoff_path": f"data/jobs/{job}/attempts/{ATTEMPT}/handoff.json",
            "handoff_sha256": ref["sha256"],
        },
    )
    for step in steps:
        _write_json(
            attempt / "steps" / step / "lifecycle.json",
            {
                "step_id": step,
                "status": "SUCCEEDED",
                "duration_ms": 50,
                "started_at": "2026-12-15T01:00:00+00:00",
                "completed_at": "2026-12-15T01:00:30+00:00",
            },
        )
    return attempt


def test_b8_cwe_aware_negative_scoring_and_sibling_cwe_equivalence(tmp_path: Path) -> None:
    assert cwes_compatible("CWE-22", "CWE-23") is True
    assert cwes_compatible("CWE-22", "CWE-327") is False
    assert cwes_compatible("CWE-287", "CWE-327") is False
    assert cwes_compatible("CWE-120", "CWE-807") is False
    assert cwes_compatible("CWE-120", "CWE-787") is True
    assert cwes_compatible("CWE-190", "CWE-195") is True
    assert cwes_compatible("CWE-78", "CWE-88") is True

    run = tmp_path / "runs" / "2026-12-15-0099"
    data = run / "data"
    _write_json(
        data / "configuration" / "resolved.json",
        {
            "jobs": {
                REVIEW_JOB: {
                    "name": REVIEW_JOB,
                    "settings": {
                        "source_dispositions": {"vendored": ["**/third_party/**"], "test": ["**/tests/**"]},
                        "budgets": {"max_output_tokens": 1_000_000, "max_model_turns": 2000},
                    },
                }
            }
        },
    )
    hist = _handoff(run, "job_source_history_analysis", {"bind.publish": "SUCCEEDED"})
    _write_json(
        hist / "binding.json",
        {
            "schema": "appsec-review/source-history-binding/1",
            "snapshot_commit": COMMIT_SHA,
            "source": {"github_repository": "acme/smoke-cwe"},
        },
    )

    f_archive = "src/archive.cpp"
    f_auth = "src/auth.cpp"
    f_parser = "src/parser.cpp"
    f_cmd = "src/cmd.cpp"
    src_ids = {
        path: f"asr:source_file:{hashlib.sha256(path.encode()).hexdigest()}"
        for path in (f_archive, f_auth, f_parser, f_cmd)
    }

    shards: list[dict[str, Any]] = []

    def add_shard(name: str, shard_id: str, rel: str, rows: list[tuple[Any, ...]], producer: dict[str, Any]) -> None:
        _write_shard(run / rel, rows)
        shards.append(
            {
                "name": name,
                "shard_id": shard_id,
                "relative_path": rel,
                "sha256": hashlib.sha256((run / rel).read_bytes()).hexdigest(),
                "fingerprint": "f" * 64,
                "producer": producer,
                "gaps": [],
                "schema": "appsec-review/retrieval-index/2",
            }
        )

    add_shard(
        "source",
        "default",
        "data/indices/source/src.sqlite",
        [(sid, "source_file", p, p, {"language": "C++"}, (p, 1, 200)) for p, sid in sorted(src_ids.items())],
        {"job": "job_target_catalog"},
    )
    add_shard("observations", "semgrep", "data/indices/observations/s.sqlite", [], {"job": "job_evidence_collection", "producer": "tool-semgrep"})
    add_shard("inventory", "deps", "data/indices/inventory/i.sqlite", [], {"job": "job_dependency_intelligence"})

    manifest_ref = _write_json(
        data / "indices" / "manifests" / "tags.json",
        {"schema": "appsec-review/retrieval-index/2", "run_id": run.name, "target_snapshot": SNAPSHOT, "indexes": shards},
    )
    _write_json(
        data / "indices" / "accepted.json",
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": run.name,
            "manifest_path": "data/indices/manifests/tags.json",
            "manifest_sha256": manifest_ref["sha256"],
            "handoff_path": f"data/jobs/job_security_tagging/attempts/{ATTEMPT}/handoff.json",
            "handoff_sha256": "0" * 64,
        },
    )
    _handoff(run, "job_security_tagging", {"publication.publish_handoff": "SUCCEEDED"})
    _handoff(run, "job_review_prioritization", {"prioritize.score": "SUCCEEDED"})
    _handoff(run, GRAPH_JOB, {"acceptance.publish_handoff": "SUCCEEDED"}, steps=("acceptance",))

    rev_attempt = _handoff(
        run,
        REVIEW_JOB,
        {"packages.assemble_lead_packages": "SUCCEEDED", "publication.publish_handoff": "SUCCEEDED"},
        steps=("packages", "publication"),
    )
    assembly = rev_attempt / "steps" / "packages" / "tasks" / "assemble_lead_packages" / "assembly"
    unit_doc = {
        "schema": "appsec-review/package-unit-context/2",
        "unit_key": "unit-main",
        "scope": {"component_id": "comp:main", "source_ids": list(src_ids.values())},
    }
    unit_raw = json.dumps(unit_doc, sort_keys=True).encode("utf-8")
    unit_sha = hashlib.sha256(unit_raw).hexdigest()
    (assembly / "unit-context").mkdir(parents=True, exist_ok=True)
    (assembly / "unit-context" / f"{unit_sha}.json").write_bytes(unit_raw)
    _write_json(
        assembly / "packages" / "hunt-1.json",
        {
            "package_id": "hunt-1",
            "kind": "hunt",
            "lane": "hunt",
            "lead_menu": [],
            "scope": {},
            "unit_context": {"schema": unit_doc["schema"], "path": f"unit-context/{unit_sha}.json", "sha256": unit_sha},
        },
    )
    _write_json(
        assembly / "package-manifest.json",
        {
            "schema": "appsec-review/review-package-manifest/1",
            "run_id": run.name,
            "admission": [],
            "packages": [{"package_id": "hunt-1", "kind": "hunt", "lane": "hunt", "unit_key": "unit-main"}],
            "units": [{"unit_key": "unit-main", "source_ids": list(src_ids.values()), "hunted": True, "package_ids": ["hunt-1"]}],
            "counts": {"dispositions": {"files": {"first_party": 4}}},
        },
    )

    def _rel(cid: str, idx: int, path_str: str, line: int) -> dict[str, Any]:
        return {
            "relation_id": f"rel-{cid}-{idx}",
            "claim_id": cid,
            "entity_id": "asr:call_site:" + f"{idx:02x}" * 32,
            "entity_kind": "call_site",
            "kind": "supports",
            "predicate": "affected_construct",
            "locator": f"{path_str}:{line}-{line}#b0-1@{SNAPSHOT}",
        }

    claims = [
        {"claim_id": "claim-ortho-crypto", "lane": "hunt", "package_id": "hunt-1", "state": "confirmed", "weakness_cwe": "CWE-327", "affected_entities": [], "state_history": []},
        {"claim_id": "claim-real-false-alarm", "lane": "hunt", "package_id": "hunt-1", "state": "confirmed", "weakness_cwe": "CWE-23", "affected_entities": [], "state_history": []},
        {"claim_id": "claim-sib-buf", "lane": "hunt", "package_id": "hunt-1", "state": "confirmed", "weakness_cwe": "CWE-787", "affected_entities": [], "state_history": []},
        {"claim_id": "claim-sib-int", "lane": "hunt", "package_id": "hunt-1", "state": "confirmed", "weakness_cwe": "CWE-195", "affected_entities": [], "state_history": []},
        {"claim_id": "claim-sib-cmd", "lane": "hunt", "package_id": "hunt-1", "state": "confirmed", "weakness_cwe": "CWE-88", "affected_entities": [], "state_history": []},
    ]
    relations = {
        "claim-ortho-crypto": [_rel("claim-ortho-crypto", 1, f_archive, 25)],
        "claim-real-false-alarm": [_rel("claim-real-false-alarm", 2, f_archive, 75)],
        "claim-sib-buf": [_rel("claim-sib-buf", 3, f_parser, 42)],
        "claim-sib-int": [_rel("claim-sib-int", 4, f_parser, 90)],
        "claim-sib-cmd": [_rel("claim-sib-cmd", 5, f_cmd, 30)],
    }
    _write_json(
        rev_attempt / "steps" / "publication" / "tasks" / "publish_claim_ledger" / "projection.json",
        {
            "schema": "appsec-review/claim-projection/1",
            "ledger_head_sha256": "1" * 64,
            "claims": claims,
            "relations": relations,
            "cells": {},
            "gaps": [],
            "evidence_requests": [],
            "judge_verdicts": {},
        },
    )
    _write_json(
        rev_attempt / "steps" / "merge" / "tasks" / "claims" / "merge.json",
        {"proposal_packages": {c["claim_id"]: ["hunt-1"] for c in claims}},
    )

    gate_packages = []
    report_findings = []
    for c in claims:
        cid = c["claim_id"]
        fid = f"fp-{cid}"
        _write_json(
            rev_attempt / "steps" / "publication" / "tasks" / "publish_handoff" / "findings" / f"{fid}.json",
            {"schema": "appsec-review/finding-package/2", "finding_package_id": fid, "claim_id": cid, "state": "confirmed", "technical_severity": "high", "title": f"Issue {cid}"},
        )
        gate_packages.append({"finding_package_id": fid, "claim_id": cid, "state": "confirmed", "bucket": "publishable", "severity": "high"})
        report_findings.append({"finding_package_id": fid, "claim_id": cid})

    _handoff(run, DOSSIER_JOB, {"dossiers.create": "SUCCEEDED"}, steps=("dossiers",))
    gate_attempt = _handoff(run, GATE_JOB, {"acceptance.publish_handoff": "SUCCEEDED"}, steps=("acceptance",))
    _write_json(
        gate_attempt / "steps" / "acceptance" / "tasks" / "publish_handoff" / "final-publication-gate.json",
        {"schema": "appsec-review/final-publication-gate/2", "run_id": run.name, "packages": gate_packages},
    )
    rep_attempt = _handoff(run, REPORT_JOB, {"acceptance.publish_handoff": "SUCCEEDED"}, steps=("report",))
    _write_json(
        rep_attempt / "steps" / "report" / "tasks" / "build" / "final-report.json",
        {"schema": "appsec-review/final-report/2", "run_id": run.name, "findings": report_findings},
    )

    key_path = tmp_path / "guide" / "answer-key.json"
    _write_json(
        key_path,
        {
            "schema": "appsec-review/smoke-answer-key/1",
            "version": "1.1.0",
            "language": "cpp",
            "tag": "v1.1.0",
            "commit": COMMIT_SHA,
            "repository": "https://github.com/acme/smoke-cwe",
            "chains": [],
            "planted": [
                {"class": "fixed_code", "id": "FX-C10", "cwe": "CWE-22", "file": f_archive, "function": "extract_entry", "introduced_span": {"start_line": 20, "end_line": 35}, "expected_disposition": "reported-as-fixed"},
                {"class": "fixed_code", "id": "FX-C11", "cwe": "CWE-22", "file": f_archive, "function": "extract_rel", "introduced_span": {"start_line": 70, "end_line": 80}, "expected_disposition": "reported-as-fixed"},
                {"class": "false_positive", "id": "FP-11", "cwe": "CWE-287", "file": f_auth, "function": "verify_sig", "span": {"start_line": 10, "end_line": 30}, "expected_disposition": "squelched"},
                {"class": "true_positive_code", "id": "TP-BUF", "cwe": "CWE-120", "file": f_parser, "function": "parse_chunk", "span": {"start_line": 40, "end_line": 45}, "expected_disposition": "reported"},
                {"class": "true_positive_code", "id": "TP-INT", "cwe": "CWE-190", "file": f_parser, "function": "calc_len", "span": {"start_line": 88, "end_line": 92}, "expected_disposition": "reported"},
                {"class": "true_positive_code", "id": "TP-CMD", "cwe": "CWE-78", "file": f_cmd, "function": "exec_job", "span": {"start_line": 30, "end_line": 30}, "expected_disposition": "reported"},
            ],
        },
    )

    score_doc = score_run(run, load_answer_key(key_path))
    validate_document(score_doc)
    scored_items = {row["id"]: row for row in score_doc["keyed"]["items"]}
    assert scored_items["FX-C10"]["outcome"] == "hit" and scored_items["FX-C10"]["stage"] == "correctly_passed"
    assert scored_items["FX-C10"]["claims"] == []
    assert scored_items["FX-C11"]["outcome"] == "miss" and scored_items["FX-C11"]["stage"] == "false_report"
    assert scored_items["TP-BUF"]["outcome"] == "hit" and scored_items["TP-BUF"]["stage"] == "confirmed"
    assert scored_items["TP-INT"]["outcome"] == "hit" and scored_items["TP-INT"]["stage"] == "confirmed"
    assert scored_items["TP-CMD"]["outcome"] == "hit" and scored_items["TP-CMD"]["stage"] == "confirmed"
    assert score_doc["keyed"]["metrics"]["reported_findings_matching_planted_true_positives"] == 3
    assert score_doc["keyed"]["metrics"]["reported_findings_matching_planted_fixed_or_false_positive"] == 1
    assert score_doc["keyed"]["metrics"]["reported_findings_unmatched"] == 1

    eff_doc = build_smoke_effectiveness(run, key_path=key_path)
    neg_by_id = {n["id"]: n for n in eff_doc["keyed"]["planted_negatives"]}
    pos_by_id = {p["id"]: p for p in eff_doc["keyed"]["planted_positives"]}
    assert neg_by_id["FX-C10"]["reconciliation"] == "CLEANLY_REJECTED"
    assert neg_by_id["FX-C11"]["reconciliation"] == "FALSE_ALARM"
    assert neg_by_id["FP-11"]["reconciliation"] == "CLEANLY_REJECTED"
    assert pos_by_id["TP-BUF"]["reconciliation"] == "MATCHED"
    assert pos_by_id["TP-INT"]["reconciliation"] == "MATCHED"
    assert pos_by_id["TP-CMD"]["reconciliation"] == "MATCHED"
    assert [u["finding_id"] for u in eff_doc["keyed"]["unplanted_code_findings"]] == ["fp-claim-ortho-crypto"]

    bench_counts = keyed_counts(score_doc, eff_doc, COMMIT_SHA)
    assert bench_counts["code"] == [3, 3]
    assert bench_counts["fixed"] == [1, 2]
    assert bench_counts["traps"] == [0, 1]
    assert bench_counts["false_alarms"] == [1, 3]
    assert bench_counts["precision"] == [3, 4]
