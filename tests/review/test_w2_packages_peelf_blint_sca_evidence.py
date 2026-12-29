"""Wave-2 Stream 7 unit regressions: OWASP compaction/retention, peelf source/ prefix, blint hardening,
SCA reachability pre-inlining, FP-6 caller-guard contradicts & TP-C9 callee qualification, products
diagnostic redaction, and OpenVEX CONSUMES parity."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from appsec_review.config.risk_exceptions import parse_risk_exceptions
from appsec_review.graph.contract import Family, GraphFact, fact_identity
from appsec_review.indexing.products import _control_assessment
from appsec_review.jobs.artifacts import DEPENDENCY_HANDOFF, TARGET_ACQUISITION
from appsec_review.jobs.job_openvex_export.job import CONSUMES as OPENVEX_CONSUMES, build_job as build_openvex_job
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind as IndexRelation,
    RelationRecord,
    RetrievalCore,
    RetrievalLimits,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.review.adjudication import adjudicate
from appsec_review.review.artifact_context import ArtifactContext
from appsec_review.review.claims import normalize_claim
from appsec_review.review.evidence import (
    resolve_handoff_target_entities,
    resolve_relation,
    satisfies,
)
from appsec_review.review.lead_families import collect_leads
from appsec_review.review.models import Admissibility, ClaimState, EvidenceRelation, Lane, Predicate, RelationKind
from appsec_review.review.package_view import ViewLimits, build_view
from appsec_review.review.packages import (
    MAX_COMPACTED_CONTROL_BYTES,
    MAX_CONTROL_ASSESSMENT_TIER,
    PackageSettings,
    _Assembler,
    assemble_packages,
    compact_control_assessment,
)
from appsec_review.review.risk_exceptions import ExceptionPolicy
from appsec_review.review.scope import accept_manifest
from appsec_review.review.units import context_entry
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from tests.fixtures.inference_review.builder import SNAPSHOT, build_accepted_index_set
from tests.review.test_graph_admissibility import (
    CELL,
    CLAIM,
    NORMALIZE_RULE,
    RECEIPT,
    RUN_ID,
    SCOPE_ID,
    graph_payload,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGE_SCHEMA = json.loads((REPO_ROOT / "docs/schemas/review-packages.schema.json").read_text(encoding="utf-8"))
UNIT_CTX_SCHEMA = json.loads(
    (REPO_ROOT / "docs/schemas/review-package-unit-context.schema.json").read_text(encoding="utf-8")
)
VIEW_SCHEMA = json.loads((REPO_ROOT / "docs/schemas/review-package-view.schema.json").read_text(encoding="utf-8"))


def _make_oversized_control_assessment(
    *,
    control_id: str,
    component_id: str,
    source_id: str,
    source_path: str,
    status: str = "not_satisfied",
    verified_gap: bool = True,
) -> dict[str, Any]:
    big_rationale = ("Detailed OWASP control obligation analysis text. " * 450)[:18_000]
    big_excerpt = ("def handler(req): return execute_raw(req.query)\n" * 220)[:9_000]
    obligations = []
    for idx in range(6):
        adverse = status == "not_satisfied" and idx == 0
        outcome = "not_satisfied" if adverse else "satisfied"
        obligations.append({
            "obligation": {
                "obligation_id": f"{control_id}:ob-{idx}",
                "rule_version": "owasp-controls/1",
                "control_identity": control_id,
                "component_id": component_id,
                "subject_id": source_id,
                "subject_scope": source_path,
                "scope": "component handler boundary " * 30,
                "invariant": "parameterized queries must bind untrusted input " * 25,
                "supported": True,
                "material": True,
                "evidence_mode": "source",
                "required_categories": ["source"],
                "required_outcome": "satisfied",
                "omitted_subject_count": 0,
            },
            "outcome": outcome,
            "final_outcome": outcome,
            "disposition": "independently_assessed",
            "rationale": big_rationale,
            "limitations": [f"limitation-{idx}-{j}: " + ("context detail " * 25) for j in range(6)],
            "gaps": [f"gap-{idx}-{j}: " + ("scoped note " * 20) for j in range(4)],
            "supporting": [
                {
                    "source_identity": source_id,
                    "locator": {"kind": "source", "path": source_path, "lines": [1, 2], "start_line": 1, "excerpt": big_excerpt},
                }
            ],
            "contradictory": [],
            "citation_checks": [
                {
                    "subject_binding": True,
                    "resolution": "resolved",
                    "reference": {"source_identity": source_id, "locator": {"kind": "source", "path": source_path, "lines": [1, 2]}},
                }
            ],
            "independent_assessment": {
                "obligation": {"obligation_id": f"{control_id}:ob-{idx}"},
                "outcome": outcome,
                "final_outcome": outcome,
                "disposition": "independently_assessed",
                "role": "independent_reviewer",
                "rationale": big_rationale,
                "citation_checks": [],
                "supporting": [],
                "contradictory": [],
            },
        })
    return {
        "assessment_mode": "assessment",
        "control_identity": control_id,
        "component_id": component_id,
        "applicability": "applicable",
        "control_status": status,
        "verification_status": "independently_assessed",
        "lead_eligible": bool(verified_gap and status == "not_satisfied"),
        "production_eligible": bool(verified_gap and status == "not_satisfied"),
        "provisional": True,
        **({"verified_gap": True} if verified_gap and status == "not_satisfied" else {}),
        "execution_completion": "complete",
        "coverage_completeness": "scoped",
        "unresolved_evidence": 0,
        "evidence_truncated": 0,
        "evidence": [
            {
                "resolved": True,
                "source_identity": source_id,
                "publication": {"sha256": "a" * 64},
                "locator": {"kind": "source", "path": source_path, "lines": [1, 2], "start_line": 1, "excerpt": big_excerpt},
            }
        ],
        "obligations": obligations,
        "observations": (
            [
                {
                    "observation_id": f"obs-{control_id}",
                    "obligation_id": f"{control_id}:ob-0",
                    "kind": "control_gap",
                    "severity": "high",
                    "mechanism": "Unparameterized SQL construction in handler " * 15,
                    "evidence": [{"source_identity": source_id, "locator": {"kind": "source", "path": source_path, "lines": [1, 2]}}],
                }
            ]
            if status == "not_satisfied"
            else []
        ),
        "disagreements": [],
        "limitations": [f"lim-{i}: " + ("pad " * 60) for i in range(10)],
        "gaps": [f"gap-{i}: " + ("pad " * 50) for i in range(6)],
        "message": "Scoped provisional control gap on handler" if status == "not_satisfied" else "",
        "interpretation": "analyst-assessed context, never direct vulnerability or component-safety proof",
        "rule_cwe": ["CWE-89"],
        "accepted_upstream_manifest": {"path": "data/indices/manifests/accepted.json", "sha256": "b" * 64},
        "workbench_reference": {
            "manifest_path": "jobs/owasp/manifest.json",
            "manifest_sha256": "c" * 64,
            "path": "jobs/owasp/assessments.jsonl",
            "sha256": "d" * 64,
            "row_id": f"row-{control_id}",
        },
    }


def test_owasp_compaction_retains_controls_and_tags_in_packages_and_unit_context(tmp_path: Path, monkeypatch) -> None:
    fixture = build_accepted_index_set(tmp_path / "owasp-run")
    scope = accept_manifest(fixture.run_root)
    src_obj = next(sf for sf in scope.source_files if sf.path == "svc/api/handler.py")
    src_id = src_obj.identity

    raw_controls = [
        _make_oversized_control_assessment(
            control_id=f"asvs:V5.3.{idx}",
            component_id="component:0001",
            source_id=src_id,
            source_path="svc/api/handler.py",
            status="not_satisfied" if idx <= 4 else "satisfied",
            verified_gap=(idx <= 4),
        )
        for idx in range(1, 8)
    ]
    for rc in raw_controls:
        assert len(canonical_json(rc)) > 100_000
        comp4 = compact_control_assessment(rc, MAX_CONTROL_ASSESSMENT_TIER)
        assert len(canonical_json(comp4)) <= MAX_COMPACTED_CONTROL_BYTES

    fake_rows = []
    for idx, rc in enumerate(raw_controls, 1):
        cid = LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, SNAPSHOT, {"owasp_test": idx}).value
        fake_rows.append(
            (
                {"identity": cid, "kind": "precomputed_fact", "payload": {"result": rc}},
                "precomputed",
                "qs-control_evidence",
                "e" * 64,
            )
        )

    monkeypatch.setattr(type(scope), "control_evidence_rows", lambda self: tuple(fake_rows), raising=False)
    import appsec_review.indexing.products as products_mod
    monkeypatch.setattr(products_mod, "load_control_assessment", lambda _r, _s, res, cache=None: res)
    monkeypatch.setattr(products_mod, "control_evidence_candidate", lambda _res: True)

    settings = PackageSettings(max_package_bytes=65_536)
    assembly = assemble_packages(scope, settings=settings)

    # 1. Validate unit-context/*.json compaction (<4 KB per control, well below max_package_bytes)
    assert assembly.unit_contexts
    py_ucs = [uc for uc in assembly.unit_contexts if src_id in uc.document["scope"]["source_ids"]]
    assert py_ucs
    for uc in py_ucs:
        jsonschema.Draft202012Validator(UNIT_CTX_SCHEMA).validate(uc.document)
        assert len(uc.body) <= settings.max_package_bytes
        uc_controls = [e for e in uc.document["context"] if e["role"] == "control_context" and "control_assessment" in e]
        assert len(uc_controls) == 7
        for entry in uc_controls:
            assert len(canonical_json(entry["control_assessment"])) <= MAX_COMPACTED_CONTROL_BYTES

    # 2. Validate finding_lead packages retain ALL 7 OWASP controls AND ALL security_tags within 65,536B
    for pkg in assembly.packages:
        doc = pkg.document()
        jsonschema.Draft202012Validator(PACKAGE_SCHEMA).validate(doc)
        assert len(pkg.body) <= settings.max_package_bytes

    py_leads = [
        pkg for pkg in assembly.packages
        if pkg.kind == "finding_lead" and src_id in pkg.document()["scope"].get("source_ids", ())
    ]
    assert py_leads
    for pkg in py_leads:
        doc = pkg.document()
        ctrl_entries = [e for e in doc["context"] if e["role"] == "control_context" and "control_assessment" in e]
        tag_entries = [e for e in doc["context"] if e["role"] == "tag"]
        assert len(ctrl_entries) == 7, "0/7 OWASP controls should be evicted"
        assert len(tag_entries) >= 1, "security_tag entries must not be evicted by oversized OWASP controls"
        for ce in ctrl_entries:
            assert len(canonical_json(ce["control_assessment"])) <= MAX_COMPACTED_CONTROL_BYTES

    # 3. Verify _context_order and trim_context precedence directly
    gap_ctrl = context_entry(
        LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, SNAPSHOT, {"k": "gap"}).value,
        "control_context",
        control_assessment=raw_controls[0],
    )
    sat_ctrl = context_entry(
        LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, SNAPSHOT, {"k": "sat"}).value,
        "control_context",
        control_assessment=raw_controls[-1],
    )
    doc_nav = context_entry(
        LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, SNAPSHOT, {"k": "nav"}).value,
        "control_context",
    )
    sec_tag = context_entry(
        LogicalIdentity.derive(EntityKind.TAG_ASSIGNMENT, SNAPSHOT, {"k": "tag"}).value,
        "tag",
    )
    assert _Assembler._context_order(gap_ctrl) < _Assembler._context_order(sec_tag) < _Assembler._context_order(sat_ctrl) < _Assembler._context_order(doc_nav)
    mixed = [gap_ctrl, sec_tag, sat_ctrl, doc_nav]
    assert _Assembler.trim_context(mixed) == "control_context" and doc_nav not in mixed
    assert _Assembler.trim_context(mixed) == "control_context" and sat_ctrl not in mixed
    # After non-gap controls are trimmed, tag trims before adverse OWASP gap
    assert _Assembler.trim_context(mixed) == "tag" and gap_ctrl in mixed


def test_peelf_dissection_source_prefix_and_blint_hardening_and_sca_reachability(tmp_path: Path) -> None:
    fixture = build_accepted_index_set(tmp_path / "peelf-blint-sca")
    pointer = json.loads((fixture.run_root / "data/indices/accepted.json").read_text(encoding="utf-8"))
    manifest = json.loads((fixture.run_root / pointer["manifest_path"]).read_text(encoding="utf-8"))
    identities = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}) for raw in manifest["indexes"]]

    # Locate native/src/parse.c in target for SHA256
    c_file = fixture.target / "native/src/parse.c"
    c_sha = file_sha256(c_file)
    c_size = c_file.stat().st_size

    # 1. Add build_security shard with peelf_dissection storing location.path = 'source/native/src/parse.c'
    bs_path = fixture.run_root / "data/indices/build_security/peelf-test.sqlite"
    bs_builder = IndexBuilder(
        bs_path, name="build_security", fingerprint="1" * 64, target_snapshot=SNAPSHOT, shard_id="peelf-test"
    )
    peelf_fn_id = LogicalIdentity.derive(EntityKind.BINARY_FUNCTION, SNAPSHOT, {"peelf": "parse_packet"})
    peelf_loc = SourceLocation(
        SNAPSHOT, "source/native/src/parse.c", c_sha, 0, c_size, 1, 1, 1, 1, {}, "peelf-dwarf-exact", 1.0
    )
    bs_builder.add_entity(
        EntityRecord(
            peelf_fn_id,
            "parse_packet",
            "parse_packet",
            "dissected function",
            {
                "producer": "tool-exe-viewer:peelf_dissection/1",
                "function": "parse_packet",
                "demangled_name": "parse_packet(char const*, unsigned long)",
                "stack_frame_bytes": 144,
                "has_stack_canary": False,
                "local_buffers": [{"name": "buf", "type": "char[64]", "size_bytes": 64}],
                "dominating_guards": [],
                "source_file": "native/src/parse.c",
                "source_line": 1,
                "va": "0x401120",
            },
            peelf_loc,
        )
    )
    bs_builder.add_coverage("build_security", "complete", None)
    identities.append(
        IndexIdentity(
            "build_security",
            "appsec-review/retrieval-index/2",
            bs_builder.build(),
            "1" * 64,
            bs_path.relative_to(fixture.run_root).as_posix(),
            {"job": "job_post_build_security_assessment"},
            (),
            "peelf-test",
        )
    )

    # 2. Add artifacts + blint scan_summary with has_canary=False, pie=True, nx=True, relro='partial', fortify=False, rpath='/opt/lib'
    elf_id = LogicalIdentity.derive(EntityKind.EXECUTABLE, SNAPSHOT, {"elf": "smoke_server"})
    blint_sum_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"blint": "summary"})
    blint_find_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"blint": "finding"})
    elf_meta = {
        "workspace_path": "build/smoke_server",
        "path": "jobs/build/smoke_server",
        "sha256": "2" * 64,
        "build_unit_id": "native-main",
    }
    art_path = fixture.run_root / "data/indices/artifacts/elf-catalog.sqlite"
    art_builder = IndexBuilder(
        art_path, name="artifacts", fingerprint="3" * 64, target_snapshot=SNAPSHOT, shard_id="elf-catalog"
    )
    art_builder.add_entity(EntityRecord(elf_id, "build/smoke_server", "smoke_server", "ELF executable", elf_meta))
    art_builder.add_coverage("artifacts", "complete", None)
    identities.append(
        IndexIdentity(
            "artifacts",
            "appsec-review/retrieval-index/2",
            art_builder.build(),
            "3" * 64,
            art_path.relative_to(fixture.run_root).as_posix(),
            {"job": "job_artifact_indexing"},
            (),
            "elf-catalog",
        )
    )

    obs_path = fixture.run_root / "data/indices/observations/artifact-sec.sqlite"
    obs_builder = IndexBuilder(
        obs_path, name="observations", fingerprint="4" * 64, target_snapshot=SNAPSHOT, shard_id="artifact-sec"
    )
    obs_builder.add_entity(
        EntityRecord(
            blint_sum_id,
            "blint-sum",
            "blint",
            "blint scan summary",
            {
                "record_kind": "scan_summary",
                "scanner_identity": "tool-blint",
                "category": "diagnostic",
                "artifact": {"canonical_identity": elf_id.value, **elf_meta},
                "gaps": [],
                "observation": {
                    "schema": "appsec-review/blint-report/1",
                    "analyzed": [
                        {
                            "report": "smoke_server-metadata.json",
                            "file_path": "/target/smoke_server",
                            "binary_type": "ELF",
                            "has_canary": False,
                            "is_pie": True,
                            "has_nx": True,
                            "relro": "partial",
                            "fortify": False,
                            "rpath": "/opt/lib",
                            "security_properties": {
                                "canary": False,
                                "pie": True,
                                "nx": True,
                                "relro": "partial",
                                "fortify": False,
                                "rpath": "/opt/lib",
                            },
                        }
                    ],
                },
            },
        )
    )
    obs_builder.add_relation(RelationRecord(IndexRelation.OBSERVED_AT, blint_sum_id.value, elf_id.value, True, 1.0))
    obs_builder.add_entity(
        EntityRecord(
            blint_find_id,
            "blint-find",
            "CHECK_CANARY",
            "Binary lacks stack canary",
            {
                "record_kind": "finding",
                "tool_id": "tool-blint",
                "category": "binary_hardening",
                "native_rule_id": "CHECK_CANARY",
                "native_severity": "high",
                "severity": "high",
                "message": "Stack canary disabled on smoke_server",
                "subject_artifact": elf_id.value,
                "artifact": elf_meta,
                "gaps": [],
                "exit_code": 0,
                "timed_out": False,
            },
        )
    )
    obs_builder.add_relation(RelationRecord(IndexRelation.OBSERVED_AT, blint_find_id.value, elf_id.value, True, 1.0))

    # 3. Add native-advisory-lookup dependency_advisory lead + inventory sca_reachability signal (TP-D1..D4 pattern)
    nat_adv_obs_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"nat_adv": "CVE-2026-0001"})
    obs_builder.add_coverage("artifact-sec", "complete", None)
    identities.append(
        IndexIdentity(
            "observations",
            "appsec-review/retrieval-index/2",
            obs_builder.build(),
            "4" * 64,
            obs_path.relative_to(fixture.run_root).as_posix(),
            {"job": "job_artifact_security_analysis"},
            (),
            "artifact-sec",
        )
    )

    nat_adv_path = fixture.run_root / "data/indices/observations/native-advisory.sqlite"
    nat_adv_builder = IndexBuilder(
        nat_adv_path, name="observations", fingerprint="5" * 64, target_snapshot=SNAPSHOT, shard_id="native-advisory"
    )
    nat_adv_builder.add_entity(
        EntityRecord(
            nat_adv_obs_id,
            "CVE-2026-0001",
            "CVE-2026-0001",
            "CVE-2026-0001 affects zlib@1.2.11",
            {
                "record_kind": "finding",
                "scanner": "native-advisory-lookup",
                "tool_id": "native-advisory-lookup",
                "observation_class": "dependency_advisory",
                "category": "dependency",
                "rule_id": "CVE-2026-0001",
                "native_rule_id": "CVE-2026-0001",
                "severity": "high",
                "native_severity": "HIGH",
                "message": "CVE-2026-0001 affects zlib@1.2.11 (NVD CPE range match)",
                "advisory_id": "CVE-2026-0001",
                "gaps": [],
            },
        )
    )
    nat_adv_builder.add_coverage("native-advisory", "complete", None)
    identities.append(
        IndexIdentity(
            "observations",
            "appsec-review/retrieval-index/2",
            nat_adv_builder.build(),
            "5" * 64,
            nat_adv_path.relative_to(fixture.run_root).as_posix(),
            {"job": "job_dependency_intelligence"},
            (),
            "native-advisory",
        )
    )

    inv_path = fixture.run_root / "data/indices/inventory/dep-intel.sqlite"
    inv_builder = IndexBuilder(
        inv_path, name="inventory", fingerprint="6" * 64, target_snapshot=SNAPSHOT, shard_id="dependency-intelligence"
    )
    dep_pkg_id = LogicalIdentity.derive(EntityKind.DEPENDENCY_PACKAGE, SNAPSHOT, {"dep": "zlib-1.2.11"})
    sca_sig_id = LogicalIdentity.derive(EntityKind.REVIEW_SIGNAL, SNAPSHOT, {"sca": "CVE-2026-0001"})
    inv_builder.add_entity(
        EntityRecord(
            dep_pkg_id,
            "dependency-zlib",
            "zlib",
            "zlib@1.2.11",
            {
                "dependency_id": "dependency-zlib",
                "name": "zlib",
                "version": "1.2.11",
                "purl": "pkg:generic/zlib@1.2.11",
                "package_root": "third_party/zlib",
                "observations": [nat_adv_obs_id.value],
            },
        )
    )
    inv_builder.add_entity(
        EntityRecord(
            sca_sig_id,
            "sca:CVE-2026-0001:zlib",
            "SCA reachability CVE-2026-0001",
            "SCA reachability zlib CVE-2026-0001 package_imported",
            {
                "signal_kind": "sca_reachability",
                "advisory_id": "CVE-2026-0001",
                "cve_ids": ["CVE-2026-0001"],
                "package_name": "zlib",
                "package_version": "1.2.11",
                "purl": "pkg:generic/zlib@1.2.11",
                "ecosystem": "native",
                "severity": "HIGH",
                "direct": True,
                "match_sources": ["native-advisory-lookup"],
                "affected_symbols": ["inflate"],
                "affected_modules": ["zlib.h"],
                "reachability": "package_imported",
                "ffi_mechanisms": ["direct_include"],
                "call_sites": [
                    {
                        "path": "source/native/src/parse.c",
                        "file_sha256": c_sha,
                        "line": 1,
                        "symbol": "zlib.h",
                        "kind": "package_import",
                        "ffi_mechanism": "direct_include",
                    },
                    *({"path": "source/native/src/parse.c", "file_sha256": c_sha, "line": line, "symbol": "inflate",
                       "kind": "call"} for line in range(2, 9)),
                ],
                "dependency_ids": ["dependency-zlib"],
            },
        )
    )
    inv_builder.add_relation(
        RelationRecord(IndexRelation.DERIVED_FROM, sca_sig_id.value, dep_pkg_id.value, True, 1.0, payload={"reachability": "package_imported"})
    )
    inv_builder.add_coverage("dependency-intelligence", "complete", None)
    identities.append(
        IndexIdentity(
            "inventory",
            "appsec-review/retrieval-index/2",
            inv_builder.build(),
            "6" * 64,
            inv_path.relative_to(fixture.run_root).as_posix(),
            {"job": "job_dependency_intelligence"},
            (),
            "dependency-intelligence",
        )
    )

    manifest_path = fixture.run_root / "data/indices/manifests/enriched-w2.json"
    write_manifest(
        manifest_path,
        run_id=fixture.run_id,
        target_snapshot=SNAPSHOT,
        target_root=fixture.target,
        indexes=identities,
        upstream_manifests=manifest.get("upstream_manifests", ()),
    )
    m_sha = file_sha256(manifest_path)
    scope = accept_manifest(fixture.run_root, manifest_path=manifest_path, manifest_sha256=m_sha)
    collection = collect_leads(scope)

    # Verify ArtifactContext.for_lead preserves security_properties and hardening flags
    art_ctx = ArtifactContext(scope)
    blint_lead = next(ld for ld in collection.leads if ld.observation_id == blint_find_id.value)
    art_records, _, _ = art_ctx.for_lead(blint_lead, limit=16)
    assert len(art_records) == 1
    assert art_records[0]["security_properties"]["canary"] is False
    assert art_records[0]["security_properties"]["has_canary"] is False
    assert art_records[0]["security_properties"]["pie"] is True
    assert art_records[0]["security_properties"]["nx"] is True
    assert art_records[0]["security_properties"]["relro"] == "partial"
    assert art_records[0]["security_properties"]["fortify"] is False
    assert art_records[0]["security_properties"]["rpath"] == "/opt/lib"
    assert "canary=false" in art_records[0]["hardening"]

    assembly = assemble_packages(scope, collection=collection)
    for pkg in assembly.packages:
        jsonschema.Draft202012Validator(PACKAGE_SCHEMA).validate(pkg.document())

    core = RetrievalCore(scope.run_root.parent, scope.run_id, manifest_path=manifest_path, manifest_sha256=m_sha)

    # Verify peelf_dissection attaches to C finding_lead & hunt PackageViews despite 'source/' prefix,
    # and blint hardening populates neighborhood.build.hardening + view.document["build"]!
    c_lead_pkg = next(
        p.document() for p in assembly.packages
        if fixture.ids["sast_critical"] in p.lead_ids
    )
    assert "canary=false" in c_lead_pkg["neighborhood"]["build"]["hardening"]
    assert "relro=partial" in c_lead_pkg["neighborhood"]["build"]["hardening"]
    c_view = build_view(c_lead_pkg, core, ViewLimits())
    jsonschema.Draft202012Validator(VIEW_SCHEMA).validate(c_view.document)
    mem_rows = [r for r in c_view.document["neighborhood"]["memory"] if r.get("role") == "peelf_dissection"]
    assert len(mem_rows) == 1
    assert mem_rows[0]["ref"] == peelf_fn_id.value
    assert mem_rows[0]["path"] == "native/src/parse.c"
    assert peelf_fn_id.value in c_view.packaged_refs
    assert "canary=false" in c_view.document["build"]["hardening"]
    assert c_view.document["build"]["security_properties"][0]["canary"] is False

    c_hunt_pkg = next(
        p.document() for p in assembly.packages
        if p.kind == "hunt" and p.document()["scope"]["build_unit_id"] == "native-main"
    )
    assert "canary=false" in c_hunt_pkg["neighborhood"]["build"]["hardening"]
    c_hunt_view = build_view(c_hunt_pkg, core, ViewLimits())
    jsonschema.Draft202012Validator(VIEW_SCHEMA).validate(c_hunt_view.document)
    assert any(r.get("role") == "peelf_dissection" and r["ref"] == peelf_fn_id.value for r in c_hunt_view.document["neighborhood"]["memory"])

    # An accepted risk takes the hardening result off the menu, but the fact still informs other findings.
    accepted = ExceptionPolicy(parse_risk_exceptions({"entries": [{
        "id": "EX-1", "product": "example-product", "reason": "Accepted.", "approved_by": "Example Owner",
        "recorded_on": "2026-01-05", "expires_on": "2026-06-30", "rules": ["CHECK_CANARY"],
        "paths": ["smoke_server"]}]}), "2026-02-01", "test")
    excepted = assemble_packages(scope, collection=collect_leads(scope, exceptions=accepted))
    menus = {row["observation_id"] for p in excepted.packages for row in p.document()["lead_menu"]}
    assert blint_find_id.value not in menus and fixture.ids["sast_critical"] in menus
    c_excepted = next(p.document() for p in excepted.packages if fixture.ids["sast_critical"] in p.lead_ids)
    assert c_excepted["neighborhood"]["build"]["hardening"] == c_lead_pkg["neighborhood"]["build"]["hardening"]
    assert core.find(identity=blint_find_id.value, limit=1)["results"]

    blint_pkg = next(p.document() for p in assembly.packages if blint_find_id.value in p.lead_ids)
    blint_view = build_view(blint_pkg, core, ViewLimits())
    jsonschema.Draft202012Validator(VIEW_SCHEMA).validate(blint_view.document)
    assert blint_view.document["leads"][0]["artifacts"][0]["security_properties"]["canary"] is False

    # Verify SCA reachability pre-inlined into dependency_advisory PackageView (<=4 KB) and rescues r5_confirmed!
    dep_pkg = next(p.document() for p in assembly.packages if nat_adv_obs_id.value in p.lead_ids)
    assert dep_pkg["scope"]["component_id"] == "component:0002"
    assert dep_pkg["scope"]["build_unit_id"] == "native-main"
    assert sca_sig_id.value in dep_pkg["retrieval"]["entity_ids"]
    assert dep_pkg_id.value in dep_pkg["retrieval"]["entity_ids"]

    dep_view = build_view(dep_pkg, core, ViewLimits())
    jsonschema.Draft202012Validator(VIEW_SCHEMA).validate(dep_view.document)
    sca_other = [r for r in dep_view.document["other_context"] if r.get("role") == "sca_reachability"]
    assert len(sca_other) == 1
    assert len(json.dumps(sca_other[0], sort_keys=True).encode("utf-8")) <= 4096
    assert sca_other[0]["reachability_class"] == "package_imported"
    assert sca_other[0]["header_includes"][0]["header"] == "zlib.h"
    assert sca_other[0]["header_includes"][0]["path"] == "native/src/parse.c"
    assert sca_sig_id.value in dep_view.packaged_refs
    assert dep_pkg_id.value in dep_view.packaged_refs
    assert dep_view.document["leads"][0]["advisory"]["sca_reachability"]["reachability_class"] == "package_imported"
    assert dep_view.document["source"], "cited_source window for #include call site should be rendered"
    assert len(dep_view.document["source"]) == 4
    assert any("4 of 8 call sites of the dependency are shown" in str(gap) for gap in dep_view.document["material_gaps"])

    # Confirm R5 confirmation using the pre-inlined packaged_refs!
    build_ref = dep_pkg["neighborhood"]["build"]["ref"]
    build_action_id = next(
        eid for eid in dep_pkg["retrieval"]["entity_ids"] if eid.startswith("asr:build_action:")
    )
    dep_claim = normalize_claim(
        lane=Lane.LEAD,
        package_id=dep_pkg["package_id"],
        affected_entities=[dep_pkg_id.value, nat_adv_obs_id.value],
        weakness_cwe="CWE-787",
        security_predicate="supply_chain_compromise",
        preconditions=[],
        statement="zlib 1.2.11 imported in native/src/parse.c is affected by CVE-2026-0001",
        accepted_cwe_ids={"CWE-787"},
    ).claim
    v_cell = "cell-" + "9" * 64
    rels = []
    for pred, eid in (
        (Predicate.AFFECTED_CONSTRUCT, dep_pkg_id.value),
        (Predicate.SOURCE_TO_SINK_REACHABILITY, sca_sig_id.value),
        (Predicate.CONFIGURATION_ENABLES, build_action_id),
    ):
        assert eid in dep_view.packaged_refs, f"{eid} must be citable in PackageView.packaged_refs"
        rel = resolve_relation(
            core,
            claim_id=dep_claim.claim_id,
            predicate=pred,
            kind=RelationKind.SUPPORTS,
            entity_id=eid,
            producing_cell_id=v_cell,
            retrieval_receipt_sha256=RECEIPT,
            role="independent_verifier",
        )
        assert isinstance(rel, EvidenceRelation) and satisfies(rel), (pred, rel)
        rels.append(rel)

    decision = adjudicate(
        dep_claim,
        rels,
        verifier_independent=True,
        scope_entities=dep_view.packaged_refs,
        verifier_cell_ids={v_cell},
        # Package obligations for dependency_advisory: AC, S2S, CFG, IMP
    )
    assert decision.state is ClaimState.CONFIRMED


def _loc(source_file: Path, rel_path: str, snapshot: str, needle: str) -> SourceLocation:
    text = source_file.read_text(encoding="utf-8")
    start = text.index(needle)
    line = text[:start].count("\n") + 1
    end_line = line + needle.count("\n")
    col = start - (text.rfind("\n", 0, start) + 1) + 1
    end_col = len(needle) - needle.rfind("\n") if "\n" in needle else col + len(needle)
    return SourceLocation(
        snapshot,
        rel_path,
        file_sha256(source_file),
        start,
        start + len(needle),
        line,
        end_line,
        col,
        end_col,
        {},
        "codeql-location-exact",
        1.0,
    )


def test_fp6_caller_bitmask_contradicts_and_tpc9_callee_handoff_qualification(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    attempt = run_root / "data/jobs/fixture/attempts/attempt_0001"
    attempt.mkdir(parents=True)
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)

    store_code = (
        "struct RingSlot {\n"
        "  char data[64];\n"
        "  unsigned int seq;\n"
        "};\n"
        "RingSlot g_ring[16];\n"
        "void write_ring_entry(RingSlot *slot, const char *src, unsigned long n, unsigned int seq) {\n"
        "  memcpy(slot->data, src, n);\n"
        "  slot->data[n] = '\\0';\n"
        "  slot->seq = seq;\n"
        "}\n"
        "void write_unmasked(RingSlot *slot, const char *src, unsigned long n) {\n"
        "  memcpy(slot->data, src, n);\n"
        "}\n"
        "unsigned int call_unmasked(const char *sample, unsigned long len) {\n"
        "  write_unmasked(&g_ring[0], sample, len);\n"
        "  return 1u;\n"
        "}\n"
        "char *serialize_metrics_batch(const char *batch_spec, unsigned long *written_out) {\n"
        "  if (batch_spec == nullptr || written_out == nullptr) {\n"
        "    return nullptr;\n"
        "  }\n"
        "  const unsigned long cap = 128;\n"
        "  char *buf = (char *)malloc(cap);\n"
        "  if (buf == nullptr) {\n"
        "    return nullptr;\n"
        "  }\n"
        "  unsigned long off = 0;\n"
        "  const char *cur = batch_spec;\n"
        "  while (*cur != '\\0') {\n"
        "    off += (unsigned long)snprintf(buf + off, cap - off, \"metric.%s\\n\", cur);\n"
        "    break;\n"
        "  }\n"
        "  *written_out = off;\n"
        "  return buf;\n"
        "}\n"
        "unsigned int record_ring_sample(const char *sample, unsigned long len) {\n"
        "  if (sample == nullptr) {\n"
        "    return 0;\n"
        "  }\n"
        "  unsigned long masked = len & 0x3fu;\n"
        "  write_ring_entry(&g_ring[0], sample, masked, 1u);\n"
        "  return 1u;\n"
        "}\n"
    )
    req_code = (
        "int handle_request(char *line, unsigned long len) {\n"
        "  unsigned long written = 0;\n"
        "  serialize_metrics_batch(line, &written);\n"
        "  record_ring_sample(line, len);\n"
        "  return 200;\n"
        "}\n"
    )
    store_file = target / "src/store.cpp"
    req_file = target / "src/request.cpp"
    store_file.write_text(store_code, encoding="utf-8")
    req_file.write_text(req_code, encoding="utf-8")

    # Source shard
    src_shard_p = run_root / "data/indices/source/default.sqlite"
    src_b = IndexBuilder(src_shard_p, name="source", fingerprint="a" * 64, target_snapshot=SNAPSHOT)
    store_src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "src/store.cpp"})
    req_src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "src/request.cpp"})
    src_b.add_entity(
        EntityRecord(
            store_src_id,
            "src/store.cpp",
            "src/store.cpp",
            "store source",
            {"path": "src/store.cpp"},
            SourceLocation(
                SNAPSHOT, "src/store.cpp", file_sha256(store_file), 0, store_file.stat().st_size,
                1, store_code.count("\n"), 1, 1, {}, "exact", 1.0
            ),
        )
    )
    src_b.add_entity(
        EntityRecord(
            req_src_id,
            "src/request.cpp",
            "src/request.cpp",
            "request source",
            {"path": "src/request.cpp"},
            SourceLocation(
                SNAPSHOT, "src/request.cpp", file_sha256(req_file), 0, req_file.stat().st_size,
                1, req_code.count("\n"), 1, 1, {}, "exact", 1.0
            ),
        )
    )
    src_b.add_coverage("source", "complete", None)

    # Graph shard for FP-6 & TP-C9
    graph_p = run_root / "data/indices/graph/cpp.sqlite"
    gb = IndexBuilder(graph_p, name="graph", fingerprint="b" * 64, target_snapshot=SNAPSHOT, shard_id="cpp")

    sym_write_ring = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"sym": "write_ring_entry"})
    sym_record_ring = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"sym": "record_ring_sample"})
    sym_write_unmasked = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"sym": "write_unmasked"})
    sym_call_unmasked = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"sym": "call_unmasked"})
    sym_serialize = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"sym": "serialize_metrics_batch"})
    sym_handle_req = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"sym": "handle_request"})

    gb.add_entity(
        EntityRecord(
            sym_write_ring, "write_ring_entry", "write_ring_entry", "", {"kind": "function"},
            _loc(store_file, "src/store.cpp", SNAPSHOT, "void write_ring_entry"),
        )
    )
    gb.add_entity(
        EntityRecord(
            sym_record_ring, "record_ring_sample", "record_ring_sample", "", {"kind": "function"},
            _loc(store_file, "src/store.cpp", SNAPSHOT, "unsigned int record_ring_sample"),
        )
    )
    gb.add_entity(
        EntityRecord(
            sym_write_unmasked, "write_unmasked", "write_unmasked", "", {"kind": "function"},
            _loc(store_file, "src/store.cpp", SNAPSHOT, "void write_unmasked"),
        )
    )
    gb.add_entity(
        EntityRecord(
            sym_call_unmasked, "call_unmasked", "call_unmasked", "", {"kind": "function"},
            _loc(store_file, "src/store.cpp", SNAPSHOT, "unsigned int call_unmasked"),
        )
    )
    gb.add_entity(
        EntityRecord(
            sym_serialize, "serialize_metrics_batch", "serialize_metrics_batch", "", {"kind": "function"},
            _loc(store_file, "src/store.cpp", SNAPSHOT, "char *serialize_metrics_batch"),
        )
    )
    gb.add_entity(
        EntityRecord(
            sym_handle_req, "handle_request", "handle_request", "", {"kind": "function"},
            _loc(req_file, "src/request.cpp", SNAPSHOT, "int handle_request"),
        )
    )

    # FP-6 caller call_site (masked) and negative-control call_site (unmasked)
    cs_masked_loc = _loc(store_file, "src/store.cpp", SNAPSHOT, "write_ring_entry(&g_ring[0], sample, masked, 1u)")
    cs_masked_id = fact_identity(
        Family.CALL_SITE, SNAPSHOT,
        {
            "scope_id": SCOPE_ID, "caller_symbol": sym_record_ring.value, "path": "src/store.cpp",
            "start_byte": cs_masked_loc.start_byte, "end_byte": cs_masked_loc.end_byte, "callee_name": "write_ring_entry",
        },
    )
    gb.add_entity(
        GraphFact(
            cs_masked_id,
            "record_ring_sample -> write_ring_entry",
            graph_payload(
                Family.CALL_SITE,
                {
                    "caller": {"symbol": sym_record_ring.value, "display": "record_ring_sample"},
                    "callee": {"symbol": sym_write_ring.value, "display": "write_ring_entry", "dispatch": "direct", "candidate_count": 1},
                },
            ),
            cs_masked_loc,
        ).to_entity()
    )

    cs_unmasked_loc = _loc(store_file, "src/store.cpp", SNAPSHOT, "write_unmasked(&g_ring[0], sample, len)")
    cs_unmasked_id = fact_identity(
        Family.CALL_SITE, SNAPSHOT,
        {
            "scope_id": SCOPE_ID, "caller_symbol": sym_call_unmasked.value, "path": "src/store.cpp",
            "start_byte": cs_unmasked_loc.start_byte, "end_byte": cs_unmasked_loc.end_byte, "callee_name": "write_unmasked",
        },
    )
    gb.add_entity(
        GraphFact(
            cs_unmasked_id,
            "call_unmasked -> write_unmasked",
            graph_payload(
                Family.CALL_SITE,
                {
                    "caller": {"symbol": sym_call_unmasked.value, "display": "call_unmasked"},
                    "callee": {"symbol": sym_write_unmasked.value, "display": "write_unmasked", "dispatch": "direct", "candidate_count": 1},
                },
            ),
            cs_unmasked_loc,
        ).to_entity()
    )
    for caller_sym, call_id, callee_sym in (
        (sym_record_ring, cs_masked_id, sym_write_ring), (sym_call_unmasked, cs_unmasked_id, sym_write_unmasked),
    ):
        gb.add_relation(RelationRecord(IndexRelation.CONTAINS, caller_sym.value, call_id.value, True, 1.0))
        gb.add_relation(RelationRecord(IndexRelation.CALLS, call_id.value, callee_sym.value, True, 1.0))
    gb.add_entity(
        EntityRecord(
            LogicalIdentity.derive(EntityKind.CODEQL_DATABASE, SNAPSHOT, {"scope_id": SCOPE_ID}),
            SCOPE_ID, f"c/c++ database {SCOPE_ID}", "",
            {"scope_id": SCOPE_ID, "families": {"call_site": {"status": "complete", "facts": 2, "counts": {}}}},
        )
    )

    # TP-C9 sink_site (snprintf) + truncated_guards partial non-bounding guard_fact + caller binary_function
    snprintf_loc = _loc(store_file, "src/store.cpp", SNAPSHOT, 'snprintf(buf + off, cap - off, "metric.%s\\n", cur)')
    snprintf_sink_id = fact_identity(
        Family.SINK_SITE, SNAPSHOT,
        {
            "scope_id": SCOPE_ID, "path": "src/store.cpp",
            "start_byte": snprintf_loc.start_byte, "end_byte": snprintf_loc.end_byte,
            "sink_class": "memory_write", "argument_index": 1,
        },
    )
    gb.add_entity(
        GraphFact(
            snprintf_sink_id,
            "snprintf [memory_write]",
            graph_payload(
                Family.SINK_SITE,
                {
                    "sink_class": "memory_write",
                    "cwe_family": "CWE-787",
                    "argument_index": 1,
                    "enclosing_function": {"symbol": sym_serialize.value, "display": "serialize_metrics_batch"},
                },
            ),
            snprintf_loc,
        ).to_entity()
    )

    null_cond_loc = _loc(store_file, "src/store.cpp", SNAPSHOT, "batch_spec == nullptr")
    trunc_guard_pl = graph_payload(
        Family.GUARD_FACT,
        {
            "sink": {"sink_site": snprintf_sink_id.value, "sink_class": "memory_write"},
            "guard_state": "dominating",
            "polarity": "false_branch",
            "condition": {"display": "batch_spec == nullptr", "in_macro": False, "location": None},
            "constrains_sink_operand": False,
            "comparison": {
                "operator": "==",
                "bound_display": "0",
                "operands": [
                    {"role": "lhs", "kind": "variable", "value": None, "text": "batch_spec", "location": None},
                    {"role": "rhs", "kind": "constant", "value": 0, "text": "nullptr", "location": None},
                ],
            },
            "destination": {"object_bytes": None},
        },
        coverage="partial",
    )
    trunc_guard_pl["gaps"] = ["truncated_guards: 1 guards of this sink exceed max_guards_per_sink=16"]
    trunc_guard_id = fact_identity(
        Family.GUARD_FACT, SNAPSHOT,
        {
            "scope_id": SCOPE_ID, "sink_identity": snprintf_sink_id.value, "condition_path": "src/store.cpp",
            "condition_start_byte": null_cond_loc.start_byte, "condition_end_byte": null_cond_loc.end_byte,
        },
    )
    gb.add_entity(GraphFact(trunc_guard_id, "dominating: batch_spec == nullptr", trunc_guard_pl, null_cond_loc).to_entity())
    gb.add_relation(RelationRecord(IndexRelation.GUARDS, trunc_guard_id.value, snprintf_sink_id.value, True, 1.0))
    gb.add_coverage(f"graph:{SCOPE_ID}:guard_fact", "partial", trunc_guard_pl["gaps"][0])
    gb.add_coverage(f"graph:{SCOPE_ID}:range_fact", "complete", None)
    gb.add_coverage(f"graph:{SCOPE_ID}:call_site", "complete", None)

    # Binary function shard for caller handle_request
    bs_p = run_root / "data/indices/build_security/bin.sqlite"
    bsb = IndexBuilder(bs_p, name="build_security", fingerprint="c" * 64, target_snapshot=SNAPSHOT, shard_id="bin")
    bin_handle_id = LogicalIdentity.derive(EntityKind.BINARY_FUNCTION, SNAPSHOT, {"va": "0x3920", "fn": "handle_request"})
    bsb.add_entity(
        EntityRecord(
            bin_handle_id,
            "handle_request",
            "handle_request",
            "",
            {
                "producer": "tool-exe-viewer:peelf_dissection/1",
                "function": "handle_request(char*, unsigned long)",
                "source_file": "src/request.cpp",
                "source_line": 1,
                "decompiled_pseudo_c": "int handle_request(char* line, unsigned long len) { serialize_metrics_batch(line, &w); return 200; }",
            },
        )
    )
    bsb.add_coverage("build_security", "complete", None)

    idx_identities = [
        IndexIdentity("source", "appsec-review/retrieval-index/2", src_b.build(), "a" * 64, src_shard_p.relative_to(run_root).as_posix(), {"job": "job_source_indexing"}),
        IndexIdentity("graph", "appsec-review/retrieval-index/2", gb.build(), "b" * 64, graph_p.relative_to(run_root).as_posix(), {"job": "job_code_graph_index", "family": "call_site", "scope_id": SCOPE_ID}, (), "cpp"),
        IndexIdentity("build_security", "appsec-review/retrieval-index/2", bsb.build(), "c" * 64, bs_p.relative_to(run_root).as_posix(), {"job": "job_post_build_security_assessment"}, (), "bin"),
    ]
    manifest_p = run_root / "data/indices/manifests/fp6-tpc9.json"
    write_manifest(manifest_p, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=target, indexes=idx_identities)
    art = {"path": manifest_p.relative_to(run_root).as_posix(), "sha256": file_sha256(manifest_p), "size_bytes": manifest_p.stat().st_size}
    from tests.handoff_fixture import write_fixture_handoff
    handoff = attempt / "handoff.json"
    write_fixture_handoff(run_root, handoff, {"source_fingerprint": SNAPSHOT, "status": "ACCEPTED", "job_id": "fixture", "attempt_id": "attempt_0001", "artifacts": [art], "outputs": {}})
    atomic_json(
        run_root / "data/indices/accepted.json",
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": RUN_ID,
            "handoff_path": handoff.relative_to(run_root).as_posix(),
            "handoff_sha256": file_sha256(handoff),
            "manifest_path": art["path"],
            "manifest_sha256": art["sha256"],
        },
    )
    core = RetrievalCore(runs, RUN_ID)

    # --- FP-6: Caller bitmask len & 0x3fu <= 63 into RingSlot::data[64] refutes missing_or_ineffective_guard ---
    fp6_claim = normalize_claim(
        lane=Lane.LEAD,
        package_id="pkg-fp6",
        affected_entities=[sym_write_ring.value],
        weakness_cwe="CWE-787",
        security_predicate="memory_corruption",
        preconditions=[],
        statement="write_ring_entry copies n bytes into RingSlot::data[64] without local bounds check",
        accepted_cwe_ids={"CWE-787"},
    ).claim
    for ref_id in (cs_masked_id.value, sym_record_ring.value):
        contra_rel = resolve_relation(
            core,
            claim_id=fp6_claim.claim_id,
            predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            kind=RelationKind.CONTRADICTS,
            entity_id=ref_id,
            producing_cell_id=CELL,
            retrieval_receipt_sha256=RECEIPT,
            role="independent_verifier",
            claim=fp6_claim,
            cell_disposition="contradicted",
        )
        assert isinstance(contra_rel, EvidenceRelation)
        assert contra_rel.kind is RelationKind.CONTRADICTS
        assert contra_rel.admissibility is Admissibility.DIRECT_FOR_MAPPED_PREDICATE
        assert satisfies(contra_rel)

    fp6_decision = adjudicate(
        fp6_claim,
        [contra_rel],
        verifier_independent=True,
        scope_entities={sym_write_ring.value, sym_record_ring.value, cs_masked_id.value},
        verifier_cell_ids={CELL},
    )
    assert fp6_decision.state is ClaimState.CONTRADICTED

    # Negative control: unmasked caller call_unmasked -> write_unmasked MUST NOT count as direct contradicts!
    unmasked_claim = normalize_claim(
        lane=Lane.LEAD,
        package_id="pkg-unmasked",
        affected_entities=[sym_write_unmasked.value],
        weakness_cwe="CWE-787",
        security_predicate="memory_corruption",
        preconditions=[],
        statement="write_unmasked copies unbounded n bytes",
        accepted_cwe_ids={"CWE-787"},
    ).claim
    bad_contra = resolve_relation(
        core,
        claim_id=unmasked_claim.claim_id,
        predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        kind=RelationKind.CONTRADICTS,
        entity_id=cs_unmasked_id.value,
        producing_cell_id=CELL,
        retrieval_receipt_sha256=RECEIPT,
        role="independent_verifier",
        claim=unmasked_claim,
        cell_disposition="contradicted",
    )
    assert isinstance(bad_contra, EvidenceRelation)
    assert not satisfies(bad_contra)

    # --- TP-C9: Club claim lists caller handle_request binary_function, verifier cites callee serialize_metrics_batch ---
    tpc9_claim = normalize_claim(
        lane=Lane.HUNT,
        package_id="independent_club:prp_tpc9",
        affected_entities=[bin_handle_id.value],
        weakness_cwe="CWE-787",
        security_predicate="memory_corruption",
        preconditions=[],
        statement="serialize_metrics_batch adds unclamped snprintf return value to off causing cap - off underflow",
        accepted_cwe_ids={"CWE-787"},
    ).claim
    admitted_refs = (bin_handle_id.value, req_src_id.value, store_src_id.value)
    handoff_ev = (store_src_id.value, sym_serialize.value, snprintf_sink_id.value, trunc_guard_id.value)
    target_ids, target_paths = resolve_handoff_target_entities(
        core, claim=tpc9_claim, evidence_set=handoff_ev, admitted_references=admitted_refs
    )
    assert "src/store.cpp" in target_paths
    assert sym_serialize.value in target_ids
    assert snprintf_sink_id.value in target_ids

    # The guards the export truncated may bound this sink, so nothing cited here shows a guard is missing.
    for cited_id in (trunc_guard_id.value, snprintf_sink_id.value, sym_serialize.value):
        sup_rel = resolve_relation(
            core,
            claim_id=tpc9_claim.claim_id,
            predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            kind=RelationKind.SUPPORTS,
            entity_id=cited_id,
            producing_cell_id=CELL,
            retrieval_receipt_sha256=RECEIPT,
            role="independent_verifier",
            claim=tpc9_claim,
            cell_disposition="confirmed",
            evidence_set=handoff_ev,
            admitted_references=admitted_refs,
        )
        assert isinstance(sup_rel, EvidenceRelation), cited_id
        assert sup_rel.kind is RelationKind.SUPPORTS
        assert not satisfies(sup_rel), cited_id


def _three_sink_core(tmp_path: Path, *, coverage: dict[str, tuple[str, str]], omit: str | None = None,
                     bounded: int | None = None, guard: dict[str, Any] | None = None,
                     guard_gap: str | None = None) -> tuple[RetrievalCore, dict[str, str]]:
    """One function with three sinks, read two results at a time.

    ``omit`` leaves the last sink without facts of that family; ``bounded`` gives one sink a bounding guard;
    ``guard`` and ``guard_gap`` change the last sink's guard fact.
    """
    last_guard = guard or {}
    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    (tmp_path / "target/src").mkdir(parents=True)
    source = tmp_path / "target/src/copy.cpp"
    calls = [f"memcpy(d{index}, s, n)" for index in range(3)]
    body = "void copy(char *d0, char *d1, char *d2, char *s, unsigned n) {\n  " + ";\n  ".join(calls) + ";\n}"
    source.write_text(body + "\n", encoding="utf-8")

    def native(location: SourceLocation) -> dict[str, Any]:
        return {"scope_id": SCOPE_ID, "path": "src/copy.cpp", "start_byte": location.start_byte,
                "end_byte": location.end_byte, "sink_class": "memory_write", "argument_index": 0}

    located = [_loc(source, "src/copy.cpp", SNAPSHOT, call) for call in calls]
    located.sort(key=lambda location: fact_identity(Family.SINK_SITE, SNAPSHOT, native(location)).value)
    graph_path = run_root / "data/indices/graph/cpp.sqlite"
    builder = IndexBuilder(graph_path, name="graph", fingerprint="b" * 64, target_snapshot=SNAPSHOT, shard_id="cpp")
    whole = _loc(source, "src/copy.cpp", SNAPSHOT, body)
    cited = {}
    for kind in (EntityKind.SYMBOL, EntityKind.SOURCE_SPAN, EntityKind.AST_NODE):
        identity = LogicalIdentity.derive(kind, SNAPSHOT, {"name": "copy"})
        builder.add_entity(EntityRecord(identity, "copy", "copy", "", {}, whole))
        cited[kind.value] = identity.value
    for index, location in enumerate(located):
        sink = fact_identity(Family.SINK_SITE, SNAPSHOT, native(location))
        cited["sink_site"] = sink.value
        builder.add_entity(GraphFact(sink, "memcpy", graph_payload(
            Family.SINK_SITE, {"sink_class": "memory_write", "cwe_family": "CWE-787", "argument_index": 0}),
            location).to_entity())
        guard: dict[str, Any] = {"sink": {"sink_site": sink.value}, "guard_state": "none", "polarity": "unknown",
                                 "constrains_sink_operand": "unknown", "comparison": None,
                                 "destination": {"object_bytes": None}}
        if index == 2:
            guard |= last_guard
        if index == bounded:
            guard |= {"guard_state": "dominating", "polarity": "true_branch", "constrains_sink_operand": True,
                      "comparison": {"operator": "<", "bound_display": "8", "operands": [
                          {"role": "lhs", "kind": "variable", "value": None, "text": "n", "location": None},
                          {"role": "rhs", "kind": "constant", "value": 8, "text": "8", "location": None}]},
                      "destination": {"object_bytes": 8}}
        interval = {"sink": {"sink_site": sink.value}, "operand_index": 2, "interval": "unknown"}
        for family, relation, result in ((Family.GUARD_FACT, IndexRelation.GUARDS, guard),
                                         (Family.RANGE_FACT, IndexRelation.DERIVED_FROM, interval)):
            if omit == family.value and index == 2:
                continue
            fact = fact_identity(family, SNAPSHOT, {
                "scope_id": SCOPE_ID, "sink_identity": sink.value,
                **({"operand_index": 2} if family is Family.RANGE_FACT else {
                    "condition_path": "src/copy.cpp", "condition_start_byte": location.start_byte,
                    "condition_end_byte": location.end_byte})})
            payload = graph_payload(family, result)
            if guard_gap and family is Family.GUARD_FACT and index == 2:
                payload["gaps"] = [guard_gap]
            builder.add_entity(GraphFact(fact, family.value, payload, location).to_entity())
            builder.add_relation(RelationRecord(relation, fact.value, sink.value, True, 1.0))
    for family, (status, gap) in coverage.items():
        builder.add_coverage(f"graph:{SCOPE_ID}:{family}", status, gap)

    manifest = run_root / "data/indices/manifests/copy.json"
    write_manifest(manifest, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=tmp_path / "target", indexes=[
        IndexIdentity("graph", "appsec-review/retrieval-index/2", builder.build(), "b" * 64,
                      graph_path.relative_to(run_root).as_posix(), {"job": "job_code_graph_index"}, (), "cpp")])
    artifact = {"path": manifest.relative_to(run_root).as_posix(), "sha256": file_sha256(manifest),
                "size_bytes": manifest.stat().st_size}
    from tests.handoff_fixture import write_fixture_handoff
    handoff = run_root / "data/jobs/fixture/attempts/attempt_0001/handoff.json"
    write_fixture_handoff(run_root, handoff, {
        "source_fingerprint": SNAPSHOT, "status": "ACCEPTED", "job_id": "fixture", "attempt_id": "attempt_0001",
        "artifacts": [artifact], "outputs": {}})
    atomic_json(run_root / "data/indices/accepted.json", {
        "schema": "appsec-review/accepted-index-set/1", "run_id": RUN_ID,
        "handoff_path": handoff.relative_to(run_root).as_posix(), "handoff_sha256": file_sha256(handoff),
        "manifest_path": artifact["path"], "manifest_sha256": artifact["sha256"]})
    return RetrievalCore(runs, RUN_ID, limits=RetrievalLimits(max_results=2)), cited


def _supports_missing_guard(core: RetrievalCore, entity_id: str) -> bool:
    relation = resolve_relation(
        core, claim_id=CLAIM, predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD, kind=RelationKind.SUPPORTS,
        entity_id=entity_id, producing_cell_id=CELL, retrieval_receipt_sha256=RECEIPT, role="independent_verifier")
    assert isinstance(relation, EvidenceRelation)
    return satisfies(relation)


SEEDED_GAPS = [
    *(f"unmapped_location: guard condition at include/other.h:{line}:3 does not resolve" for line in range(1, 20)),
    "unattached_guard: guard row for sink src/other.cpp:9 has no published sink_site",
    "export_unavailable: range_conversions; conversion chains are unknown",
    "truncated_guards: sink sink_site:sha256:" + "0" * 64 + ": 2 guards omitted",
    "inexact_locations: 4 guard_fact facts have an inexact location",
    "incomplete_facts: 3 guard_fact facts are partial",
    "seeded_neighborhood: facts cover functions within 2 call steps of 5 finding locations; "
    "absence outside it is not evidence",
]


def _scope_gap(*gaps: str, status: str = "partial") -> tuple[str, str]:
    """A seeded scope's published coverage row: its gap list is shortened as the graph job shortens it."""
    from appsec_review.jobs.job_code_graph_index.producers import bounded_gaps
    return status, "; ".join(bounded_gaps([*gaps, *SEEDED_GAPS], 12))


SEEDED = {"guard_fact": _scope_gap(), "range_fact": _scope_gap()}


def test_analysed_sinks_without_a_bound_support_the_claim_in_a_partial_seeded_scope(tmp_path: Path) -> None:
    core, cited = _three_sink_core(tmp_path, coverage=SEEDED)
    assert {kind: _supports_missing_guard(core, entity_id) for kind, entity_id in cited.items()} == {
        "sink_site": True, "symbol": True, "source_span": True, "ast_node": True}


UNRELATED_CHECK = {"guard_state": "dominating", "polarity": "true_branch", "constrains_sink_operand": False}


def test_a_dominating_check_of_something_else_leaves_the_sink_unguarded(tmp_path: Path) -> None:
    core, cited = _three_sink_core(tmp_path, coverage=SEEDED, guard=UNRELATED_CHECK)
    assert _supports_missing_guard(core, cited["sink_site"])


@pytest.mark.parametrize("case", [
    {"coverage": SEEDED | {"guard_fact": _scope_gap(status="unavailable")}},
    {"coverage": SEEDED | {"range_fact": _scope_gap(status="unavailable")}},
    {"coverage": {"guard_fact": SEEDED["guard_fact"]}},
    {"coverage": {"range_fact": SEEDED["range_fact"]}},
    {"coverage": SEEDED | {"guard_fact": _scope_gap("export_truncated: guards exported 10 of 20 rows")}},
    {"coverage": SEEDED | {"range_fact": _scope_gap("export_truncated: ranges exported 10 of 20 rows")}},
    {"coverage": SEEDED | {"guard_fact": _scope_gap(
        "max_facts_per_family_per_scope: 7 guard_fact facts beyond 100 were not published")}},
    {"coverage": SEEDED, "omit": "guard_fact"},
    {"coverage": SEEDED, "omit": "range_fact"},
    {"coverage": SEEDED, "bounded": 2},
    {"coverage": SEEDED, "guard": UNRELATED_CHECK | {"constrains_sink_operand": "unknown"}},
    {"coverage": SEEDED, "guard_gap": "guards_left_out: 1 guards of this sink were not published"},
    {"coverage": SEEDED, "guard_gap": "truncated_guards: 1 guards of this sink exceed max_guards_per_sink=32"},
], ids=["guards-unavailable", "ranges-unavailable", "no-range-row", "no-guard-row", "guards-truncated",
        "ranges-truncated", "guards-capped", "sink-without-guard-fact", "sink-without-range-fact",
        "last-sink-bounded", "dominating-relation-unknown", "guard-left-out", "guards-per-sink-truncated"])
def test_missing_guard_data_never_supports_a_missing_guard_claim(tmp_path: Path, case: dict[str, Any]) -> None:
    core, cited = _three_sink_core(tmp_path, **case)
    assert not any(_supports_missing_guard(core, entity_id) for entity_id in cited.values())


def test_products_preserves_diagnostic_token_cap_codes_and_openvex_declares_consumes() -> None:
    record = {
        "control_identity": "asvs:V5.3.4",
        "component_id": "component:0001",
        "applicability": "applicable",
        "control_status": "cannot_verify",
        "verification_status": "unresolved",
        "assessment_mode": "assessment",
        "lead_eligible": False,
        "obligations": [],
        "observations": [],
        "disagreements": [],
        "limitations": [
            "worker_failed: ModelTokenCapExceeded: model_token_cap",
            "budget telemetry: max_output_tokens=4096, prompt_tokens: 12000",
            "leaked config: password = super_secret_fixture_pw",
        ],
        "gaps": ["ModelTokenCapExceeded: model_token_cap"],
    }
    publication = {
        "assessment_mode": "assessment",
        "assessment_bounds": {"max_source_lines": 120},
        "accepted_upstream_manifest": {"path": "data/indices/manifests/m.json", "sha256": "a" * 64},
    }
    reference = {
        "manifest_path": "jobs/owasp/manifest.json",
        "manifest_sha256": "b" * 64,
        "path": "jobs/owasp/rows.jsonl",
        "sha256": "c" * 64,
        "row_id": "r1",
    }
    assessed = _control_assessment(record, publication, reference, resolver=None)
    assert "ModelTokenCapExceeded: model_token_cap" in assessed["gaps"]
    assert any("ModelTokenCapExceeded: model_token_cap" in lim for lim in assessed["limitations"])
    assert any("max_output_tokens=4096" in lim for lim in assessed["limitations"])
    assert not any("super_secret_fixture_pw" in lim for lim in assessed["limitations"])
    assert any("<redacted:" in lim for lim in assessed["limitations"])

    # OpenVEX CONSUMES contract parity
    assert DEPENDENCY_HANDOFF in OPENVEX_CONSUMES
    assert TARGET_ACQUISITION in OPENVEX_CONSUMES
    assert len(OPENVEX_CONSUMES) == len(set(OPENVEX_CONSUMES))
    job_obj = build_openvex_job()
    assert DEPENDENCY_HANDOFF in job_obj.consumes
    assert TARGET_ACQUISITION in job_obj.consumes


def test_trim_context_baseline_order_and_dominating_guard_contradicts(tmp_path: Path) -> None:
    # Preserve baseline trim_context order when no control_context is present
    capped = [
        context_entry("asr:component:" + "1" * 64, "component"),
        context_entry("asr:tag_assignment:" + "2" * 64, "tag"),
        context_entry("asr:call_site:" + "3" * 64, "caller"),
        context_entry("asr:priority_item:" + "4" * 64, "priority"),
    ]
    assert [_Assembler.trim_context(capped) for _ in range(5)] == ["tag", "priority", "caller", "component", None]

    # Dominating bounding guard_fact under truncated_guards partial coverage still counts as direct contradicts
    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    attempt = run_root / "data/jobs/fixture/attempts/attempt_0001"
    attempt.mkdir(parents=True)
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    c_src = target / "src/ring.cpp"
    c_src.write_text("void write_slot(char *dst, const char *src, unsigned n) {\n  if (n > 64) return;\n  memcpy(dst, src, n);\n}\n", encoding="utf-8")

    graph_p = run_root / "data/indices/graph/ring.sqlite"
    gb = IndexBuilder(graph_p, name="graph", fingerprint="d" * 64, target_snapshot=SNAPSHOT, shard_id="ring")
    sink_loc = _loc(c_src, "src/ring.cpp", SNAPSHOT, "memcpy(dst, src, n)")
    cond_loc = _loc(c_src, "src/ring.cpp", SNAPSHOT, "n > 64")
    sink_id = fact_identity(
        Family.SINK_SITE, SNAPSHOT,
        {"scope_id": SCOPE_ID, "path": "src/ring.cpp", "start_byte": sink_loc.start_byte, "end_byte": sink_loc.end_byte, "sink_class": "memory_write", "argument_index": 0},
    )
    gb.add_entity(GraphFact(sink_id, "memcpy", graph_payload(Family.SINK_SITE, {"sink_class": "memory_write", "cwe_family": "CWE-787", "argument_index": 0}), sink_loc).to_entity())

    dom_pl = graph_payload(
        Family.GUARD_FACT,
        {
            "sink": {"sink_site": sink_id.value, "sink_class": "memory_write"},
            "guard_state": "dominating",
            "polarity": "false_branch",
            "condition": None,
            "constrains_sink_operand": True,
            "comparison": {
                "operator": ">",
                "bound_display": "64",
                "operands": [
                    {"role": "lhs", "kind": "variable", "value": None, "text": "n", "location": None},
                    {"role": "rhs", "kind": "constant", "value": 64, "text": "64", "location": None},
                ],
            },
            "destination": {"object_bytes": 64},
        },
        coverage="partial",
    )
    dom_pl["gaps"] = ["truncated_guards: 1 guards of this sink exceed max_guards_per_sink=16"]
    dom_id = fact_identity(
        Family.GUARD_FACT, SNAPSHOT,
        {"scope_id": SCOPE_ID, "sink_identity": sink_id.value, "condition_path": "src/ring.cpp", "condition_start_byte": cond_loc.start_byte, "condition_end_byte": cond_loc.end_byte},
    )
    gb.add_entity(GraphFact(dom_id, "if (n > 64) return", dom_pl, cond_loc).to_entity())
    gb.add_relation(RelationRecord(IndexRelation.GUARDS, dom_id.value, sink_id.value, True, 1.0))
    gb.add_coverage("graph", "complete", None)

    manifest_p = run_root / "data/indices/manifests/ring.json"
    write_manifest(
        manifest_p, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=target,
        indexes=[IndexIdentity("graph", "appsec-review/retrieval-index/2", gb.build(), "d" * 64, graph_p.relative_to(run_root).as_posix(), {"job": "job_code_graph_index"}, (), "ring")],
    )
    art = {"path": manifest_p.relative_to(run_root).as_posix(), "sha256": file_sha256(manifest_p), "size_bytes": manifest_p.stat().st_size}
    from tests.handoff_fixture import write_fixture_handoff
    handoff = attempt / "handoff.json"
    write_fixture_handoff(run_root, handoff, {"source_fingerprint": SNAPSHOT, "status": "ACCEPTED", "job_id": "fixture", "attempt_id": "attempt_0001", "artifacts": [art], "outputs": {}})
    atomic_json(run_root / "data/indices/accepted.json", {"schema": "appsec-review/accepted-index-set/1", "run_id": RUN_ID, "handoff_path": handoff.relative_to(run_root).as_posix(), "handoff_sha256": file_sha256(handoff), "manifest_path": art["path"], "manifest_sha256": art["sha256"]})

    core = RetrievalCore(runs, RUN_ID)
    rel = resolve_relation(
        core,
        claim_id=CLAIM,
        predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        kind=RelationKind.CONTRADICTS,
        entity_id=dom_id.value,
        producing_cell_id=CELL,
        retrieval_receipt_sha256=RECEIPT,
        cell_disposition="refuted",
    )
    assert isinstance(rel, EvidenceRelation)
    assert rel.kind is RelationKind.CONTRADICTS
    assert rel.admissibility is Admissibility.DIRECT_FOR_MAPPED_PREDICATE
    assert satisfies(rel)
