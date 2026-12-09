"""Focused unit tests for post-build inference compaction budgets, topology counts, and truncation gaps."""
from __future__ import annotations

from appsec_review.interchange import GapCode
from appsec_review.jobs.job_post_build_security_assessment.assessment import GUIDANCE_IDENTITY
from appsec_review.jobs.job_post_build_security_assessment.job import (
    _compact_inference_request,
    _compaction_gap_details,
)
from appsec_review.storage import canonical_json


def test_post_build_compact_inference_request_fits_token_safe_budget_and_keeps_failures() -> None:
    assert GUIDANCE_IDENTITY == "build-security-inference-guidance/2"
    big_symbols = [f"_Z6symbol_{i:04d}v" for i in range(600)]
    request = {
        "project_id": "root",
        "build_system": "cmake",
        "topology": {"actions": 60, "artifacts": 40},
        "actions": [
            {
                "build_action_id": f"act-{i:03d}",
                "classification": "compile" if i < 32 else "unknown",
                "toolchain": {"executable": "/usr/bin/clang++", "extra_blob": "x" * 2000},
                "argv": ["clang++", "-O2", "-g", f"src/file_{i}.cpp"],
                "discovered_inputs": [f"/usr/include/header_{j}.h" for j in range(150)],
                "outputs": [f"build/file_{i}.o"],
                "compile_unit_id": f"cu-{i:03d}",
            }
            for i in range(60)
        ],
        "artifacts": [
            {
                "artifact_id": f"art-{i:03d}",
                "sha256": f"{i:064x}",
                "format": "ELF",
                "kind": "executable" if i < 2 else "object",
                "architecture": "x86_64",
                "bits": 64,
                "debug": {"has_dwarf": True},
                "hardening": {"pie": i == 0, "nx": True, "relro": "full"},
                "symbols": big_symbols,
                "exports": big_symbols,
                "imports": big_symbols,
                "sections": [f".text.{j}" for j in range(200)],
                "gaps": [],
            }
            for i in range(40)
        ],
        "deterministic_results": [
            {
                "check_id": "HARDENING_PIE" if i < 5 else "HARDENING_NX",
                "scope": f"art-{i % 40:03d}",
                "status": "FAIL" if i < 5 else ("NOT_APPLICABLE" if i % 3 == 0 else "PASS"),
                "evidence": [f"evidence-{i}"],
                "verbose_blob": "y" * 500,
            }
            for i in range(700)
        ],
        "coverage_gaps": [f"gap-{i}" for i in range(80)],
    }
    raw = canonical_json(request)
    assert len(raw) > 500_000

    compacted, encoded = _compact_inference_request(request, 32_000 * 4)
    assert len(encoded) <= 40_000
    fail_checks = [c for c in compacted["deterministic_results"] if c["status"] == "FAIL"]
    assert len(fail_checks) == 5
    assert all("symbols" not in art and "sections" not in art for art in compacted["artifacts"])
    assert all(act["classification"] != "unknown" for act in compacted["actions"])
    assert compacted["topology"]["compacted"] is True
    assert compacted["topology"]["raw_actions"] == 60
    assert compacted["topology"]["raw_artifacts"] == 40
    assert compacted["topology"]["raw_deterministic_results"] == 700

    gap_info = _compaction_gap_details(compacted, unit_id="inference.native_units", scope_id="root")
    assert gap_info is not None
    assert gap_info["producer_gap"]["code"] == GapCode.TRUNCATED.value
    assert "actions=" in gap_info["message"]
    assert "deterministic_results=" in gap_info["message"]


def test_compact_inference_request_caps_over_500_artifacts_prefers_linked_binaries_and_converges() -> None:
    request = {
        "schema": "appsec-review/build-security-inference-request/1",
        "guidance": GUIDANCE_IDENTITY,
        "case_id": "mega-native",
        "topology": {"actions": 300, "artifacts": 600},
        "actions": [
            {
                "build_action_id": f"act-{i:04d}",
                "classification": "linker" if i < 6 else "compiler",
                "toolchain": {"executable": "/usr/bin/clang++"},
                "argv": ["clang++", "-O2", "-fstack-protector-strong", f"src/unit_{i:04d}.cpp"],
                "outputs": [f"build/unit_{i:04d}.o"],
                "compile_unit_id": f"cu-{i:04d}",
            }
            for i in range(300)
        ],
        "artifacts": [
            {
                "artifact_id": f"art-{i:04d}",
                "sha256": f"{i + 1:064x}",
                "format": "ELF",
                "kind": ("executable" if i == 598 else ("shared_library" if i == 599 else "object")),
                "architecture": "x86_64",
                "bits": 64,
                "rpath": "/opt/custom/lib",
                "dependencies": ["libc.so.6", "libpthread.so.0", "libssl.so.3"],
                "debug": {"has_dwarf": True, "dwarf_version": 5},
                "hardening": {"pie": False, "nx": True, "relro": "partial", "canary": True, "fortify": False},
                "imports": [f"imp_{j}" for j in range(40)],
                "exports": [f"exp_{j}" for j in range(40)],
                "gaps": ["probe note"],
            }
            for i in range(600)
        ],
        "deterministic_results": [
            {
                "check_id": f"CHECK_{i:03d}",
                "scope": f"art-{i:04d}",
                "status": "FAIL",
                "severity": "MEDIUM",
                "evidence": [f"ev-{i:04d}-a", f"ev-{i:04d}-b"],
                "message": "missing PIE hardening on binary artifact " + ("z" * 120),
            }
            for i in range(80)
        ],
        "coverage_gaps": [f"upstream gap {i:03d}: missing auxiliary linker map" for i in range(300)],
    }

    compacted, encoded = _compact_inference_request(request, 32_000 * 4)
    assert len(encoded) <= 40_000
    assert len(compacted["artifacts"]) < 600
    submitted_ids = {item["artifact_id"] for item in compacted["artifacts"]}
    assert "art-0598" in submitted_ids
    assert "art-0599" in submitted_ids

    topo = compacted["topology"]
    assert topo["compacted"] is True
    assert topo["raw_artifacts"] == 600
    assert topo["submitted_artifacts"] == len(compacted["artifacts"])
    assert topo["raw_deterministic_results"] == 80
    assert topo["submitted_deterministic_results"] == len(compacted["deterministic_results"])

    gap_info = _compaction_gap_details(compacted, unit_id="inference.native_units", scope_id="mega-native")
    assert gap_info is not None
    assert gap_info["producer_gap"]["code"] == GapCode.TRUNCATED.value
    assert f"artifacts={len(compacted['artifacts'])}/600" in gap_info["message"]

    # Also verify extreme tight budget (4096 bytes) still converges <= target_bytes
    tiny_doc, tiny_enc = _compact_inference_request(request, 4096)
    assert len(tiny_enc) <= 4096


def test_o1_runtime_profiles_enable_post_build_model_and_admit_same_run_recovery() -> None:
    from copy import deepcopy
    import json
    from pathlib import Path
    import pytest
    from appsec_review.config import load_config, profile_override_keys
    from appsec_review.config.loader import PROFILES
    from appsec_review.config.operational import operational_changes
    from appsec_review.jobs.job_review_intake.job import required_models

    repo_root = Path(__file__).resolve().parents[3]
    disabled_profiles = {"dev", "wsollers1-dev"}
    enabled_profiles = set(PROFILES) - disabled_profiles
    assert enabled_profiles >= {
        "prod",
        "copilot-prod",
        "copilot-carbon-prod",
        "copilot-prod-astra-6.2",
        "copilot-prod-opus-5.5",
        "copilot-dev",
        "copilot-dev-astra-6.2",
        "copilot-dev-gemini",
        "copilot-dev-opus-5.5",
    }

    for profile in PROFILES:
        loaded = load_config(repo_root / "appsec-review.toml", profile=profile)
        resolved = json.loads(loaded.resolved_json)
        model_cfg = resolved["jobs"]["job_post_build_security_assessment"]["settings"]["model"]
        required, not_required = required_models(resolved)
        req_jobs = {item["job_id"] for item in required}
        not_req_jobs = {item["job_id"] for item in not_required}
        if profile in disabled_profiles:
            assert model_cfg["enabled"] is False, profile
            assert "job_post_build_security_assessment" in not_req_jobs, profile
        else:
            assert model_cfg["enabled"] is True, profile
            assert "job_post_build_security_assessment" in req_jobs, profile

    assert profile_override_keys({
        "jobs": {"job_post_build_security_assessment": {"settings": {"model": {"enabled": True}}}}
    }) == ("jobs.job_post_build_security_assessment.settings.model.enabled",)
    with pytest.raises(ValueError, match=r"model\.enabled"):
        profile_override_keys({
            "jobs": {"job_post_build_security_assessment": {"settings": {"model": {"enabled": False}}}}
        })
    with pytest.raises(ValueError, match="Boolean"):
        profile_override_keys({
            "jobs": {"job_post_build_security_assessment": {"settings": {"model": {"enabled": "true"}}}}
        })

    # Same-run recovery admission when frozen resolved.json had model.enabled == false
    after_astra = json.loads(
        load_config(repo_root / "appsec-review.toml", profile="copilot-dev-astra-6.2").resolved_json
    )
    before_astra = deepcopy(after_astra)
    before_astra["jobs"]["job_post_build_security_assessment"]["settings"]["model"]["enabled"] = False
    before_astra["configuration_profile"]["document"]["jobs"][
        "job_post_build_security_assessment"
    ]["settings"]["model"].pop("enabled", None)
    before_astra["configuration_profile"]["keys"] = [
        key
        for key in before_astra["configuration_profile"]["keys"]
        if key != "jobs.job_post_build_security_assessment.settings.model.enabled"
    ]
    before_astra["configuration_profile"]["sha256"] = "a" * 64
    deltas = operational_changes(before_astra, after_astra)
    by_target = {(row["job_id"], tuple(row["path"])): row for row in deltas}
    assert ("job_post_build_security_assessment", ("settings", "model", "enabled")) in by_target
    assert by_target[("job_post_build_security_assessment", ("settings", "model", "enabled"))]["before"] is False
    assert by_target[("job_post_build_security_assessment", ("settings", "model", "enabled"))]["after"] is True


def test_o1_800k_budget_preserves_400_actions_and_400_artifacts_without_truncation() -> None:
    request = {
        "schema": "appsec-review/build-security-inference-request/1",
        "guidance": GUIDANCE_IDENTITY,
        "case_id": "freeciv-like",
        "topology": {"actions": 400, "artifacts": 400},
        "actions": [
            {
                "build_action_id": f"act-{i:04d}",
                "classification": "linker_driver" if i < 10 else "compiler",
                "toolchain": {"executable": "/usr/bin/cc", "family": "gcc"},
                "argv": ["cc", "-O2", "-fstack-protector-strong", "-fPIC", f"src/unit_{i:04d}.c", "-o", f"build/unit_{i:04d}.c.o"],
                "outputs": [f"build/unit_{i:04d}.c.o"],
                "compile_unit_id": f"cu-{i:04d}",
            }
            for i in range(400)
        ],
        "artifacts": [
            {
                "artifact_id": f"art-{i:04d}",
                "sha256": f"{i + 1:064x}",
                "format": "ELF",
                "kind": "shared_library" if i < 4 else "object",
                "architecture": "x86_64",
                "bits": 64,
                "hardening": {"pie": True, "nx": True, "relro": True, "now": True},
                "gaps": [],
            }
            for i in range(400)
        ],
        "deterministic_results": [
            {
                "check_id": "elf.now",
                "scope": f"art-{i:04d}",
                "status": "FAIL" if i < 12 else "PASS",
                "evidence": [f"ev-{i:04d}"],
            }
            for i in range(200)
        ],
        "coverage_gaps": [],
    }
    compacted, encoded = _compact_inference_request(request, 800_000 * 4)
    assert len(encoded) > 40_000
    assert len(compacted["actions"]) == 400
    assert len(compacted["artifacts"]) == 400
    assert compacted["topology"].get("compacted") is not True
    assert _compaction_gap_details(compacted, unit_id="inference.native_units", scope_id="freeciv-like") is None


def test_bound_inference_prompt_preserves_tail_elf_fails_link_actions_and_raw_denominators() -> None:
    from appsec_review.jobs.job_post_build_security_assessment.assessment import (
        INFERENCE_PROPOSAL_SCHEMA,
        PostBuildBounds,
        bound_inference_prompt,
        validate_inference,
    )

    # Mirrors FreeCiv topology: 530 compile actions followed by 46 link/archive actions,
    # 421 .o objects + 41 linked binaries/libraries, and 2,650 gnu.* checks before 3,196 elf.* checks (31 FAIL).
    raw_actions = [
        {"build_action_id": f"act-cc-{i:04d}", "classification": "compiler", "argv": ["cc", "-c", f"u{i}.c"]}
        for i in range(530)
    ] + [
        {
            "build_action_id": f"act-ld-{i:02d}",
            "classification": "linker_driver" if i < 10 else "archiver",
            "argv": ["cc", "-o", f"build/bin-{i:02d}"],
        }
        for i in range(46)
    ]
    raw_artifacts = [
        {"artifact_id": f"build/obj-{i:04d}.o", "sha256": f"{i + 1:064x}", "kind": "object"}
        for i in range(421)
    ] + [
        {
            "artifact_id": f"build/bin-{i:02d}",
            "sha256": f"{10_000 + i:064x}",
            "kind": "executable" if i < 7 else "shared_library",
        }
        for i in range(41)
    ]
    gnu_checks = [
        {
            "check_id": "gnu.stack_protector",
            "scope": f"cu-{i:04d}",
            "status": "UNKNOWN" if i % 2 == 0 else "PASS",
            "evidence": [f"act-cc-{i % 530:04d}"],
        }
        for i in range(2650)
    ]
    elf_checks = [
        {
            "check_id": "elf.bind_now" if i < 31 else "elf.nx",
            "scope": f"build/bin-{i % 10:02d}" if i < 31 else f"build/obj-{i % 421:04d}.o",
            "status": "FAIL" if i < 31 else "NOT_APPLICABLE",
            "evidence": [f"{10_000 + (i % 10):064x}"] if i < 31 else [f"{(i % 421) + 1:064x}"],
        }
        for i in range(3196)
    ]
    raw_request = {
        "schema": "appsec-review/build-security-inference-request/1",
        "guidance": GUIDANCE_IDENTITY,
        "case_id": "freeciv-native",
        "topology": {"actions": len(raw_actions), "artifacts": len(raw_artifacts)},
        "actions": raw_actions,
        "artifacts": raw_artifacts,
        "deterministic_results": gnu_checks + elf_checks,
        "coverage_gaps": ["upstream gap 1"],
    }

    bounded = bound_inference_prompt(raw_request, PostBuildBounds())
    kept_fails = [chk for chk in bounded["deterministic_results"] if chk["status"] == "FAIL"]
    assert len(kept_fails) == 31
    kept_link_actions = [
        act for act in bounded["actions"] if act["classification"] in {"linker_driver", "archiver"}
    ]
    assert len(kept_link_actions) == 46
    kept_binaries = [art for art in bounded["artifacts"] if art["kind"] != "object"]
    assert len(kept_binaries) == 41

    enum_ids = bounded["response_schema"]["properties"]["observations"]["items"]["properties"]["check_id"]["enum"]
    assert enum_ids == ["elf.bind_now", "elf.nx", "gnu.stack_protector"]

    gap_without_byte_compact = _compaction_gap_details(
        bounded, unit_id="inference.native_units", scope_id="freeciv-native",
    )
    assert gap_without_byte_compact is not None
    assert "actions=400/576" in gap_without_byte_compact["message"]
    assert "artifacts=400/462" in gap_without_byte_compact["message"]
    assert "deterministic_results=1000/5846" in gap_without_byte_compact["message"]

    compacted, _ = _compact_inference_request(bounded, 32_000 * 4)
    gap_after_byte_compact = _compaction_gap_details(
        compacted, unit_id="inference.native_units", scope_id="freeciv-native",
    )
    assert gap_after_byte_compact is not None
    assert "/576" in gap_after_byte_compact["message"]
    assert "/5846" in gap_after_byte_compact["message"]
    assert sum(chk["status"] == "FAIL" for chk in compacted["deterministic_results"]) == 31

    # Multi-evidence link+artifact and homogeneous multi-binary FAIL observations validate cleanly,
    # while mixed PASS/FAIL unscoped claims are still rejected.
    checks_for_val = [
        {"check_id": "elf.bind_now", "scope": "build/bin-00", "status": "FAIL", "evidence": [f"{10_000:064x}"]},
        {"check_id": "elf.bind_now", "scope": "build/bin-01", "status": "FAIL", "evidence": [f"{10_001:064x}"]},
        {"check_id": "elf.nx", "scope": "build/bin-00", "status": "PASS", "evidence": [f"{10_000:064x}"]},
        {"check_id": "elf.nx", "scope": "build/bin-01", "status": "FAIL", "evidence": [f"{10_001:064x}"]},
    ]
    aliases = {"build/bin-00": f"{10_000:064x}", "build/bin-01": f"{10_001:064x}"}
    known = {"act-ld-00", "build/bin-00", "build/bin-01", f"{10_000:064x}", f"{10_001:064x}"}
    proposal = {
        "schema": INFERENCE_PROPOSAL_SCHEMA,
        "summary": "ELF binaries are linked without -Wl,-z,now, leaving PLT GOT writable.",
        "observations": [
            {
                "claim": "bin-00 linked by act-ld-00 lacks immediate symbol binding",
                "check_id": "elf.bind_now",
                "scope": "build/bin-00",
                "evidence_ids": ["build/bin-00", "act-ld-00"],
                "rationale": "Linker invocation omitted -Wl,-z,now and ELF lacks BIND_NOW.",
                "controls": ["ASVS-V14.2.1"],
            },
            {
                "claim": "Both bin-00 and bin-01 lack BIND_NOW",
                "check_id": "elf.bind_now",
                "evidence_ids": ["build/bin-00", "build/bin-01"],
            },
            {
                "claim": "Mixed NX status without scope is ambiguous",
                "check_id": "elf.nx",
                "evidence_ids": ["build/bin-00", "build/bin-01"],
            },
        ],
    }
    validated = validate_inference(proposal, checks=checks_for_val, evidence_ids=known, evidence_aliases=aliases)
    assert validated["confirmed_count"] == 2
    assert len(validated["rejections"]) == 1
    assert validated["rejections"][0]["index"] == 2
