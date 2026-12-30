"""Unit tests for canonical binary-hardening triage, non-text context, and manifest excerpt expansion."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config.inference_review import ModelProfileSettings
from appsec_review.inference import ModelResult
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.review.lead_families import Lead, with_triage
from appsec_review.review.lead_triage import (
    MANIFEST_MAX_EXCERPT_LINES,
    RESULT_SCHEMA,
    TriageGuidance,
    binary_hardening_decision,
    build_request,
    estimated_tokens,
    excerpt_window,
    finding_fingerprint,
    finding_input,
    handoff_summary,
    run_triage,
)
from appsec_review.review.lead_triage_rules import (
    BINARY_HARDENING_RULES_VERSION,
    BINARY_HARDENING_TABLE_SHA256,
)
from appsec_review.review.lead_triage_settings import TriageRule, TriageSettings
from appsec_review.review.references import CweConsequence, CweEntry, CweReference

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = SchemaSet(REPO_ROOT / "docs" / "schemas" / "inference-security-review")
PROFILE = ModelProfileSettings("copilot-sdk", "gpt-6.3-astra", "medium", 32_000, 1_400, 0, 2, 60)
GUIDANCE = TriageGuidance({"sha256": "a" * 64}, "bounded triage guidance")


def _lead(
    identifier: str,
    *,
    family: str = "source_sast",
    scanner: str = "tool-unknown",
    rule: str = "unknown-rule",
    reported: str = "unknown",
    native: str | None = None,
    cwes: tuple[str, ...] = (),
    path: str | None = "src/a.c",
    line: int | None = 2,
    message: str | None = "scanner message",
    related: tuple[tuple[str, str], ...] = (),
    component_hint: str | None = None,
    build_unit_hint: str | None = None,
) -> Lead:
    return Lead(
        observation_id=identifier,
        family=family,
        scanner=scanner,
        rule_id=rule,
        native_severity=native,
        reported_severity=reported,
        severity_basis="no-native-severity" if reported == "unknown" else "native-label",
        message=message,
        rule_cwe=cwes,
        path=path,
        start_line=line,
        location_exact=bool(path and line and line > 0),
        shard_name="observations",
        shard_id="default",
        shard_sha256="b" * 64,
        related=related,
        component_hint=component_hint,
        build_unit_hint=build_unit_hint,
    )


def _settings(*rules: TriageRule, batch_size: int = 20, max_excerpt_lines: int = 24) -> TriageSettings:
    return TriageSettings(True, batch_size, "triage", 500, max_excerpt_lines, 200, tuple(rules))


CANONICAL_BINARY_CASES: tuple[tuple[str, str, str, str, str], ...] = (
    ("nx-elf", "deterministic-build-security-rules", "elf.nx_stack", "high", "nx"),
    ("nx-blint", "tool-blint:3.4.0", "CHECK_NX", "high", "nx"),
    ("nx-pe", "deterministic-build-security-rules", "pe.nx_compat", "high", "nx"),
    ("canary-elf", "deterministic-build-security-rules", "elf.stack_canary", "medium", "canary"),
    ("canary-checksec", "tool-checksec", "stack-canary", "medium", "canary"),
    ("canary-pe-gs", "deterministic-build-security-rules", "pe.gs", "medium", "canary"),
    ("pie-elf", "deterministic-build-security-rules", "elf.pie", "medium", "pie"),
    ("pie-blint", "tool-blint", "CHECK_PIE", "medium", "pie"),
    ("aslr-pe", "deterministic-build-security-rules", "pe.dynamic_base", "medium", "aslr"),
    ("relro-elf", "deterministic-build-security-rules", "elf.relro", "medium", "relro"),
    ("bind-now-elf", "deterministic-build-security-rules", "elf.now", "medium", "bind_now"),
    ("bind-now-checksec", "hardening-check", "immediate-binding", "medium", "bind_now"),
    ("rpath-blint", "tool-blint", "CHECK_RPATH", "medium", "rpath"),
    ("runpath-checksec", "checksec", "elf.runpath", "medium", "runpath"),
    ("fortify-elf", "deterministic-build-security-rules", "elf.fortify", "low", "fortify"),
    ("fortify-hardening", "hardening-check", "fortify_source", "low", "fortify"),
    ("cfi-elf", "deterministic-build-security-rules", "elf.control_flow", "low", "control-flow"),
    ("cfi-pe-cfg", "deterministic-build-security-rules", "pe.guard_cf", "low", "control-flow"),
    ("cfi-shadow-stack", "checksec", "shadow_stack", "low", "shadow-stack"),
    ("symbols-unstripped", "checksec", "unstripped", "low", "unstripped"),
)


@pytest.mark.parametrize(
    ("case_id", "scanner", "rule_id", "expected_severity", "expected_keyword"),
    CANONICAL_BINARY_CASES,
    ids=[case[0] for case in CANONICAL_BINARY_CASES],
)
def test_canonical_binary_hardening_rules_resolve_deterministically_with_zero_model_calls(
    case_id: str,
    scanner: str,
    rule_id: str,
    expected_severity: str,
    expected_keyword: str,
) -> None:
    assert len(BINARY_HARDENING_TABLE_SHA256) == 64
    target = _lead(
        f"lead-{case_id}",
        family="post_build_hardening",
        scanner=scanner,
        rule=rule_id,
        path=None,
        line=None,
        message=f"post-build hardening check {rule_id} FAILED on ELF executable studio-udp-server",
    )

    def forbid_model(*_args: Any, **_kwargs: Any) -> ModelResult:
        raise AssertionError("canonical binary hardening checks must resolve deterministically before model calls")

    outcome = run_triage(
        [target],
        settings=_settings(),
        profile=PROFILE,
        infer=forbid_model,
        read_excerpt=lambda _l: (None, "entity has no resolving source location"),
        reference=None,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
    )

    assert outcome.model_calls == 0
    assert outcome.document["counts"]["rule_table"] == 1
    assert outcome.document["counts"]["unresolved"] == 0
    row = outcome.document["leads"][0]
    assert row["origin"] == "deterministic" and row["state"] == "assessed"
    assessed = row["assessed"]
    assert assessed["value"] == expected_severity
    assert assessed["source"] == "rule_table"
    assert assessed["basis"] == "rule_semantics"
    assert assessed["rule_or_prompt_version"].startswith(f"{BINARY_HARDENING_RULES_VERSION}#binary_hardening/")
    assert expected_keyword in assessed["reason"].lower()

    # Validate full severity_record and handoff_summary against repository JSON schemas.
    triaged = with_triage(target, outcome.assessments[target.observation_id])
    assert triaged.effective_severity == expected_severity
    summary = handoff_summary(outcome.document, None)
    handoff_branch = SCHEMAS.documents["handoff.schema.json"]["properties"]["lead_severity_triage"]["oneOf"][1]
    assert set(summary) <= set(handoff_branch["properties"])


def test_unknown_custom_rules_and_non_binary_scanners_still_route_to_model_and_preserve_precedence() -> None:
    # 1. Non-binary scanner with a rule name resembling "canary" must NOT match binary hardening rules.
    non_binary = _lead("lead-non-binary", family="source_sast", scanner="tool-unknown", rule="stack_canary")
    assert binary_hardening_decision(non_binary) is None

    # 2. Canonical binary scanner with an unknown/custom rule must NOT match binary hardening rules.
    custom_binary = _lead(
        "lead-custom-binary",
        family="artifact_scanner",
        scanner="tool-blint",
        rule="CHECK_ABI_FLOOR",
        path="build/libmedia.so.1",
        line=0,
        message="ABI floor exceeds baseline glibc symbol version (abi_floor=GLIBC_2.38; binary=libmedia.so.1)",
        related=(("asr:library:" + "e" * 64, "artifact"),),
        component_hint="media-service",
        build_unit_hint="build-unit-media",
    )
    assert binary_hardening_decision(custom_binary) is None

    # 3. Explicit operator TriageRule and pinned CWE catalog take precedence over built-in binary hardening rules.
    overridden_binary = _lead(
        "lead-overridden-binary",
        family="post_build_hardening",
        scanner="tool-checksec",
        rule="stack_canary",
        path=None,
        line=None,
    )
    cwe_binary = _lead(
        "lead-cwe-binary",
        family="post_build_hardening",
        scanner="tool-checksec",
        rule="fortify_source",
        cwes=("CWE-120",),
        path=None,
        line=None,
    )
    consequence = CweConsequence(1, ("Integrity", "Availability"), ("Modify Memory", "Execute Unauthorized Code or Commands"))
    reference = CweReference(
        "mitre_catalog",
        {"CWE-120": CweEntry("CWE-120", "Buffer Copy without Checking Size of Input", "Base", (consequence,))},
        snapshot_id="mitre-test",
        manifest_sha256="c" * 64,
        version="4.20",
        consequences_indexed=True,
    )
    operator_rule = TriageRule(
        "checksec", "high", "exposure", "Internet-facing UDP daemon requires stack canary enforcement.", rule="stack_canary"
    )

    seen_findings: list[dict[str, Any]] = []

    def fake_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        findings = list(request.task_input["findings"])
        seen_findings.extend(findings)
        return ModelResult(
            {
                "schema": RESULT_SCHEMA,
                "items": [
                    {
                        "lead_id": item["lead_id"],
                        "severity": "low",
                        "basis": "rule_semantics",
                        "reason": f"Assessed {item['lead_id']} from supplied metadata.",
                    }
                    for item in findings
                ],
            },
            input_tokens=120,
            output_tokens=40,
        )

    outcome = run_triage(
        [non_binary, custom_binary, overridden_binary, cwe_binary],
        settings=_settings(operator_rule),
        profile=PROFILE,
        infer=fake_infer,
        read_excerpt=lambda lead_obj: (
            (["int check(void) { return 0; }"], None)
            if lead_obj.observation_id == "lead-non-binary"
            else (None, "source excerpt is not decodable text")
        ),
        reference=reference,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
    )

    assert outcome.model_calls == 1
    assert [f["lead_id"] for f in seen_findings] == ["lead-custom-binary", "lead-non-binary"]
    rows = {row["lead_id"]: row for row in outcome.document["leads"]}
    # Operator rule overrode built-in medium -> high with lead-severity-rules/1 version.
    assert rows["lead-overridden-binary"]["assessed"]["value"] == "high"
    assert rows["lead-overridden-binary"]["assessed"]["basis"] == "exposure"
    assert rows["lead-overridden-binary"]["assessed"]["rule_or_prompt_version"].startswith("lead-severity-rules/1#")
    # Pinned CWE catalog overrode built-in low -> high with cwe_catalog source.
    assert rows["lead-cwe-binary"]["assessed"]["source"] == "cwe_catalog"
    assert rows["lead-cwe-binary"]["assessed"]["value"] == "high"


def test_non_text_binary_leads_carry_structured_artifact_context_instead_of_blind_stub() -> None:
    elf_lead = _lead(
        "lead-elf-custom",
        family="post_build_hardening",
        scanner="deterministic-build-security-rules",
        rule="elf.custom_segment_flags",
        path="build/studio-udp-server",
        line=1,
        message=(
            "post-build hardening check elf.custom_segment_flags FAILED on ELF executable studio-udp-server "
            "(segment_rwx=true; build_root=data/cpp/build)"
        ),
        related=(("asr:executable:" + "1" * 64, "artifact"),),
        component_hint="gameserver",
        build_unit_hint="build-unit-gameserver",
    )
    cfg = _settings()
    item = finding_input(
        elf_lead,
        settings=cfg,
        reader=lambda _l: (None, "source excerpt is not decodable text"),
        reference=None,
        impact=None,
    )

    assert item["excerpt"] is None
    assert item["excerpt_unavailable"] == "source excerpt is not decodable text"
    ctx = item.get("artifact_context")
    assert isinstance(ctx, dict)
    assert ctx["artifact_kind"] == "binary_or_non_text"
    assert "studio-udp-server" in ctx["finding_description"]
    summary = ctx["evidence_summary"]
    assert summary["family"] == "post_build_hardening"
    assert summary["scanner"] == "deterministic-build-security-rules"
    assert summary["rule_id"] == "elf.custom_segment_flags"
    assert summary["artifact_path"] == "build/studio-udp-server"
    assert summary["component_hint"] == "gameserver"
    assert summary["build_unit_hint"] == "build-unit-gameserver"
    assert summary["related_artifacts"] == ["asr:executable:" + "1" * 64]
    assert ctx["properties"]["segment_rwx"] == "true"
    assert ctx["properties"]["build_root"] == "data/cpp/build"

    # Cache fingerprint binds artifact_context, while ordinary source-backed findings omit artifact_context completely.
    fp_with_ctx = finding_fingerprint(item, settings=cfg, profile=PROFILE, guidance=GUIDANCE)
    without_ctx = {k: v for k, v in item.items() if k != "artifact_context"}
    assert fp_with_ctx != finding_fingerprint(without_ctx, settings=cfg, profile=PROFILE, guidance=GUIDANCE)

    source_lead = _lead("lead-c-src", family="source_sast", scanner="tool-semgrep", rule="c.custom", path="src/main.c", line=2)
    source_item = finding_input(
        source_lead,
        settings=cfg,
        reader=lambda _l: (["int main(void) {", "  return 0;", "}"], None),
        reference=None,
        impact=None,
    )
    assert "artifact_context" not in source_item


def test_k8s_multi_document_yaml_extracts_full_enclosing_document_without_bleeding_across_separators() -> None:
    # Document 1 (lines 1..74): Deployment with anchor at kind: Deployment (line 2) and securityContext at line 55.
    # Separator --- at line 75.
    # Document 2 (lines 76..92): Service that must NOT bleed into Document 1's excerpt.
    doc1_lines = [
        "apiVersion: apps/v1",                      # line 1
        "kind: Deployment",                         # line 2 (anchor)
        "metadata:",                                # line 3
        "  name: gameserver",                       # line 4
        "  namespace: camera-studio",               # line 5
        "  labels:",                                # line 6
        "    app: gameserver",                      # line 7
        "spec:",                                    # line 8
        "  replicas: 2",                            # line 9
        "  selector:",                              # line 10
        "    matchLabels:",                         # line 11
        "      app: gameserver",                    # line 12
        "  template:",                              # line 13
        "    metadata:",                            # line 14
        "      labels:",                            # line 15
        "        app: gameserver",                  # line 16
        "    spec:",                                # line 17
        "      serviceAccountName: workload-sa",    # line 18
        "      automountServiceAccountToken: true", # line 19
        "      containers:",                        # line 20
        "        - name: gameserver",               # line 21
        "          image: registry.local/gs:1.4.2", # line 22
        *[f"          # env padding line {idx}" for idx in range(23, 55)],
        "          securityContext:",               # line 55
        "            privileged: true",             # line 56
        "            runAsNonRoot: false",          # line 57
        "            readOnlyRootFilesystem: false",# line 58
        "            allowPrivilegeEscalation: true",# line 59
        "          resources:",                     # line 60
        "            requests:",                    # line 61
        "              cpu: 250m",                  # line 62
        "              memory: 512Mi",              # line 63
        "            limits:",                      # line 64
        "              cpu: 1000m",                 # line 65
        "              memory: 1Gi",                # line 66
        *[f"          # probe line {idx}" for idx in range(67, 75)],
    ]
    assert len(doc1_lines) == 74
    assert doc1_lines[1] == "kind: Deployment"
    assert doc1_lines[54] == "          securityContext:"

    doc2_lines = [
        "apiVersion: v1",
        "kind: Service",
        "metadata:",
        "  name: gameserver-unrelated-service",
        "spec:",
        "  type: ClusterIP",
        "  ports:",
        "    - port: 7777",
    ]
    yaml_lines = [*doc1_lines, "---", *doc2_lines]

    k8s_lead = _lead(
        "lead-k8s-deploy",
        family="config_scanner",
        scanner="tool-checkov",
        rule="CKV_K8S_16",
        path="deploy/k8s/gameserver.yaml",
        line=2,
        message="Container should not be privileged",
    )
    item = finding_input(
        k8s_lead,
        settings=_settings(max_excerpt_lines=24),
        reader=lambda _l: (yaml_lines, None),
        reference=None,
        impact=None,
    )

    assert item["excerpt"] is not None
    assert len(item["excerpt"]) == 74 <= MANIFEST_MAX_EXCERPT_LINES
    rendered = "\n".join(item["excerpt"])
    assert "1| apiVersion: apps/v1" in rendered
    assert "2| kind: Deployment" in rendered
    assert "55|           securityContext:" in rendered
    assert "56|             privileged: true" in rendered
    assert "65|               cpu: 1000m" in rendered
    assert "gameserver-unrelated-service" not in rendered
    assert "kind: Service" not in rendered
    assert "| ---" not in rendered

    # Also verify a middle YAML document bounded on BOTH sides by --- (like deploy/k8s/backend.yaml).
    middle_yaml = [
        "apiVersion: v1",
        "kind: PersistentVolumeClaim",
        "metadata:",
        "  name: pvc-before",
        "---",
        *doc1_lines,
        "---",
        *doc2_lines,
    ]
    middle_lead = replace(k8s_lead, observation_id="lead-k8s-middle", start_line=7)  # kind: Deployment in doc 2
    middle_item = finding_input(
        middle_lead,
        settings=_settings(max_excerpt_lines=24),
        reader=lambda _l: (middle_yaml, None),
        reference=None,
        impact=None,
    )
    assert len(middle_item["excerpt"]) == 74
    middle_rendered = "\n".join(middle_item["excerpt"])
    assert "pvc-before" not in middle_rendered
    assert "gameserver-unrelated-service" not in middle_rendered
    assert "60|           securityContext:" in middle_rendered


def test_terraform_hcl_extracts_enclosing_resource_block_and_caps_oversized_manifests() -> None:
    # Resource 1 (lines 1..70): resource "azurerm_kubernetes_cluster" at line 1, network_profile at line 60.
    # Resource 2 (lines 72..78): separate resource that must NOT bleed into Resource 1's excerpt.
    aks_block = [
        'resource "azurerm_kubernetes_cluster" "studio" {',  # line 1 (anchor)
        '  name                = "aks-${lookup(var.names, "prod#1", "{fallback}")}"',
        "  location            = azurerm_resource_group.studio.location",
        "  resource_group_name = azurerm_resource_group.studio.name",
        "  dns_prefix          = var.aks_dns_prefix",
        *[f'  # cluster setting line {idx}' for idx in range(6, 50)],
        "  default_node_pool {",
        '    name       = "systempool"',
        "    node_count = 3",
        '    vm_size    = "Standard_DS3_v2"',
        "  }",
        *[f'  # addon setting line {idx}' for idx in range(55, 59)],
        "  network_profile {",                               # line 59
        '    network_plugin = "kubenet"',                    # line 60 (security attribute)
        '    network_policy = "calico"',                     # line 61
        '    service_cidr   = "10.43.0.0/16"',               # line 62
        "  }",                                               # line 63
        *[f'  # identity line {idx}' for idx in range(64, 70)],
        "}",                                                 # line 70
    ]
    assert len(aks_block) == 70
    assert aks_block[59] == '    network_plugin = "kubenet"'

    trailing_resource = [
        "",
        'resource "azurerm_role_assignment" "unrelated_after" {',
        "  scope                = azurerm_resource_group.studio.id",
        '  role_definition_name = "Contributor"',
        "}",
    ]
    tf_lines = [*aks_block, *trailing_resource]

    tf_lead = _lead(
        "lead-tf-aks",
        family="config_scanner",
        scanner="tool-checkov",
        rule="CKV2_AZURE_29",
        path="deploy/terraform/main.tf",
        line=1,
        message="Ensure AKS cluster has Azure CNI networking enabled",
    )
    tf_item = finding_input(
        tf_lead,
        settings=_settings(max_excerpt_lines=24),
        reader=lambda _l: (tf_lines, None),
        reference=None,
        impact=None,
    )
    assert tf_item["excerpt"] is not None
    assert len(tf_item["excerpt"]) == 70 <= MANIFEST_MAX_EXCERPT_LINES
    tf_rendered = "\n".join(tf_item["excerpt"])
    assert '1| resource "azurerm_kubernetes_cluster" "studio" {' in tf_rendered
    assert '60|     network_plugin = "kubenet"' in tf_rendered
    assert "70| }" in tf_rendered
    assert "unrelated_after" not in tf_rendered

    # Oversized HCL resource (>120 lines) caps cleanly at <= 120 lines.
    huge_tf = [
        'resource "azurerm_kubernetes_cluster" "huge" {',
        *[f'  tag_{idx:03d} = "val"' for idx in range(2, 165)],
        "}",
    ]
    huge_item = finding_input(
        replace(tf_lead, observation_id="lead-tf-huge"),
        settings=_settings(max_excerpt_lines=24),
        reader=lambda _l: (huge_tf, None),
        reference=None,
        impact=None,
    )
    assert len(huge_item["excerpt"]) == MANIFEST_MAX_EXCERPT_LINES


def test_code_files_preserve_exact_max_excerpt_lines_and_manifest_batches_presplit_by_token_cap() -> None:
    code_lines = [f"int line_{idx:03d}(int x) {{ return x + {idx}; }}" for idx in range(1, 101)]
    cfg = _settings(batch_size=4, max_excerpt_lines=24)

    for path in ("src/engine/parser.cpp", "src/service/auth.py"):
        code_lead = _lead(f"lead-{Path(path).suffix}", path=path, line=50)
        item = finding_input(code_lead, settings=cfg, reader=lambda _l: (code_lines, None), reference=None, impact=None)
        expected_first, expected_window = excerpt_window(code_lines, 50, 24)
        expected_excerpt = [f"{expected_first + offset}| {text}" for offset, text in enumerate(expected_window)]
        assert item["excerpt"] == expected_excerpt
        assert len(item["excerpt"]) == 24

    # A line is shown to its end, however long it is.
    long = "int n = " + "a + " * 200 + "b; copy(to, from, n);"
    item = finding_input(_lead("lead-long", path="src/a.c", line=1), settings=cfg, reader=lambda _l: ([long], None),
                         reference=None, impact=None)
    assert item["excerpt"] == [f"1| {long}"]

    # Secret redaction still applies inside declarative manifests.
    secret_yaml = _lead(
        "lead-yaml-secret",
        family="secret",
        scanner="tool-gitleaks",
        rule="generic-api-key",
        path="deploy/k8s/secret.yaml",
        line=4,
    )
    secret_lines = [
        "apiVersion: v1",
        "kind: Secret",
        "stringData:",
        '  API_TOKEN: "super-secret-production-token-value"',
    ]
    secret_item = finding_input(
        secret_yaml,
        settings=cfg,
        reader=lambda _l: (secret_lines, None),
        reference=None,
        impact=None,
    )
    rendered_secret = "\n".join(secret_item["excerpt"])
    assert "super-secret-production-token-value" not in rendered_secret
    assert "<redacted:" in rendered_secret

    # Dynamic token-cap batch pre-splitting splits expanded manifest excerpts cleanly without overflowing max_input_tokens.
    manifest_lines = [
        "apiVersion: apps/v1",
        "kind: Deployment",
        *[f"  field_{idx:03d}: configuration-value-{idx:03d}" for idx in range(3, 95)],
    ]
    manifest_leads = [
        _lead(
            f"lead-manifest-{idx:02d}",
            family="config_scanner",
            scanner="tool-checkov",
            rule=f"CKV_K8S_{100 + idx}",
            path="deploy/k8s/workloads.yaml",
            line=2,
        )
        for idx in range(4)
    ]
    manifest_items = [
        finding_input(item, settings=cfg, reader=lambda _l: (manifest_lines, None), reference=None, impact=None)
        for item in manifest_leads
    ]
    catalog = {"cwe_catalog_version": None, "cwe_catalog_sha256": None, "note": "context"}
    two_tok = estimated_tokens(
        build_request(manifest_items[:2], guidance=GUIDANCE, profile=PROFILE, name="triage", catalog=catalog, settings=cfg, batch_id="batch-0001")
    )
    four_tok = estimated_tokens(
        build_request(manifest_items, guidance=GUIDANCE, profile=PROFILE, name="triage", catalog=catalog, settings=cfg, batch_id="batch-0001")
    )
    tight_profile = replace(PROFILE, max_input_tokens=(two_tok + four_tok) // 2)

    dispatched_batches: list[list[str]] = []

    def check_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        assert estimated_tokens(request) <= tight_profile.max_input_tokens
        ids = [f["lead_id"] for f in request.task_input["findings"]]
        dispatched_batches.append(ids)
        return ModelResult(
            {
                "schema": RESULT_SCHEMA,
                "items": [
                    {"lead_id": lid, "severity": "medium", "basis": "code_context", "reason": "Full deployment visible."}
                    for lid in ids
                ],
            },
            input_tokens=200,
            output_tokens=50,
        )

    outcome = run_triage(
        manifest_leads,
        settings=cfg,
        profile=tight_profile,
        infer=check_infer,
        read_excerpt=lambda _l: (manifest_lines, None),
        reference=None,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
        slots=lambda _live, _waiting: 1,
    )
    assert outcome.model_calls == 2
    assert dispatched_batches == [
        ["lead-manifest-00", "lead-manifest-01"],
        ["lead-manifest-02", "lead-manifest-03"],
    ]
    assert outcome.document["counts"]["assessed_leads"] == 4
    assert outcome.document["counts"]["unresolved"] == 0


def test_dockerfile_stages_and_structured_configs_extract_enclosing_sections_and_respect_char_cap() -> None:
    dockerfile_lines = [
        "# syntax=docker/dockerfile:1",
        "ARG BASE_TAG=1.22",
        "FROM golang:${BASE_TAG} AS builder",
        "WORKDIR /src",
        *[f"RUN echo build-step-{idx}" for idx in range(5, 36)],
        "FROM gcr.io/distroless/static-debian12:nonroot AS runtime",  # line 36 (stage 2 start)
        "WORKDIR /app",
        *[f"LABEL org.opencontainers.image.meta.{idx}='v'" for idx in range(38, 70)],
        "COPY --from=builder /out/server /app/server",
        "USER 0:0",                                                   # line 71 (security setting)
        'ENTRYPOINT ["/app/server"]',                                 # line 72
    ]
    df_lead = _lead(
        "lead-dockerfile-stage2",
        family="config_scanner",
        scanner="tool-checkov",
        rule="CKV_DOCKER_8",
        path="deploy/docker/Dockerfile.gameserver",
        line=36,
        message="Ensure the last USER is not root",
    )
    df_item = finding_input(
        df_lead,
        settings=_settings(max_excerpt_lines=24),
        reader=lambda _l: (dockerfile_lines, None),
        reference=None,
        impact=None,
    )
    df_rendered = "\n".join(df_item["excerpt"])
    assert "36| FROM gcr.io/distroless/static-debian12:nonroot AS runtime" in df_rendered
    assert "71| USER 0:0" in df_rendered
    assert "AS builder" not in df_rendered

    # TOML > 120 lines extracts enclosing [section] forward without bleeding into unrelated sections.
    toml_lines = [
        "[server]",
        *[f'header_{idx:03d} = "ok"' for idx in range(2, 70)],
        "[tls]",                                     # line 70 (anchor)
        *[f'cipher_{idx:03d} = "TLS_AES_256"' for idx in range(71, 118)],
        "insecure_skip_verify = true",               # line 118
        "[logging]",                                 # line 119
        *[f'log_{idx:03d} = "info"' for idx in range(120, 145)],
    ]
    toml_lead = _lead(
        "lead-toml-tls",
        family="config_scanner",
        scanner="tool-trivy",
        rule="AVD-CONF-0001",
        path="config/gateway.toml",
        line=70,
    )
    toml_item = finding_input(
        toml_lead,
        settings=_settings(max_excerpt_lines=24),
        reader=lambda _l: (toml_lines, None),
        reference=None,
        impact=None,
    )
    toml_rendered = "\n".join(toml_item["excerpt"])
    assert "70| [tls]" in toml_rendered
    assert "118| insecure_skip_verify = true" in toml_rendered
    assert "[server]" not in toml_rendered
    assert "[logging]" not in toml_rendered

    # Dense wide lines stay strictly within MANIFEST_MAX_EXCERPT_LINES and character budget while retaining anchor.
    dense_json = ["{"] + [f'  "k_{idx:03d}": "' + ("x" * 170) + '",' for idx in range(2, 119)] + ['  "end": true', "}"]
    json_lead = _lead(
        "lead-dense-json",
        family="config_scanner",
        scanner="tool-checkov",
        rule="CKV_JSON_1",
        path="deploy/arm/template.json",
        line=45,
    )
    json_item = finding_input(
        json_lead,
        settings=_settings(max_excerpt_lines=24),
        reader=lambda _l: (dense_json, None),
        reference=None,
        impact=None,
    )
    assert json_item["excerpt"] is not None
    assert len(json_item["excerpt"]) <= MANIFEST_MAX_EXCERPT_LINES
    assert any(line.startswith("45| ") for line in json_item["excerpt"])
