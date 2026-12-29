"""Focused unit tests for ``extract_declarations`` (Wave 1 Chunk A — ``facts.declarations``)."""
from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.threat_model.contract import (
    AssetKind,
    AssetSensitivity,
    AssumptionCategory,
    AssumptionState,
    Basis,
    BoundaryKind,
    EvidenceRecord,
    FactKind,
    InputState,
    Limits,
    MitigationState,
    Publication,
    RoleKind,
    SecurityProperty,
    Stride,
    TrustLevel,
    canonical_sha256,
)
from appsec_review.threat_model.lanes import extract_declarations
from appsec_review.threat_model.msbuild_projects import read_build_projects
from appsec_review.threat_model.reference import load_reference
from appsec_review.threat_model.view import BuildPresence, BuildProject
from tests.test_generic_key_hits import observed
from tests.test_threat_model_index_view import CATALOG, Run, admitted, entity
from tests.threat_model_support import FakeEvidenceView, record, span
from appsec_review.retrieval import EntityKind
from appsec_review.storage import atomic_json

ROOT = Path(__file__).resolve().parents[1]
REF = load_reference(ROOT)


def _artifact_record(producer: str, output_kind: str, path: str, payload: dict, *, sha: str = "d" * 64) -> EvidenceRecord:
    return EvidenceRecord(
        entity_id=path,
        entity_kind=output_kind,
        name=Path(path).name,
        payload=payload,
        publication=Publication(producer, output_kind, None, None, sha),
    )


def _owasp_record(family: str, rec_name: str, payload: dict, *,
                  shard_path: str | None = None, sha: str = "e" * 64) -> EvidenceRecord:
    rel = shard_path or f"data/indexes/owasp/{family}/shard-0000.json"
    return EvidenceRecord(
        entity_id=rel,
        entity_kind=f"owasp_{family}",
        name=rec_name,
        payload=payload,
        publication=Publication("job_owasp_control_assessment", "owasp_workbench", "owasp", family, sha),
    )


def test_deployment_inventory_gap_is_emitted_only_when_required() -> None:
    view = FakeEvidenceView()
    default_res = extract_declarations(view, REF, Limits())
    assert default_res.facts == ()
    assert default_res.gaps == ()
    assert len(default_res.ledger) == 13
    assert all(row.state is InputState.ABSENT for row in default_res.ledger)

    required_res = extract_declarations(view, REF, Limits(), require_deployment_inventory=True)
    assert len(required_res.gaps) == 1
    gap = required_res.gaps[0]
    assert gap["code"] == "input_unavailable"
    assert gap["unit_id"] == "facts.declarations"
    assert "deployment_inventory_unavailable" in gap["reason"]


def test_dependencies_and_native_spdx_emit_datastores_external_entities_boundaries_and_risks() -> None:
    view = FakeEvidenceView().add(
        record(
            "job_dependency_intelligence",
            "dependency_context",
            "dependency_package",
            "dep:psycopg",
            {"name": "psycopg2-binary", "component_id": "comp-backend"},
        ),
        record(
            "job_dependency_intelligence",
            "dependency_context",
            "dependency_package",
            "dep:auth0",
            {"name": "auth0-python", "component_id": "comp-auth", "vulnerabilities": ["GHSA-1234"]},
        ),
        record(
            "job_dependency_intelligence",
            "dependency_context",
            "review_signal",
            "dep:signal:redis",
            {"package_name": "redis", "component_id": "comp-cache", "summary": "Unpinned redis client advisory"},
        ),
    ).add_artifact(
        _artifact_record(
            "job_dependency_intelligence",
            "native_spdx",
            "data/jobs/job_dependency_intelligence/attempts/attempt_0001/steps/publication/tasks/publish_sbom/bom.spdx.json",
            {
                "spdxVersion": "SPDX-2.3",
                "packages": [
                    {"SPDXID": "SPDXRef-stripe", "name": "stripe", "component_id": "comp-billing",
                     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/stripe@5.0"}],
                     "sourceInfo": "acquired package info from installed python package manifest file: "
                                   "/billing/requirements.txt, /jobs/requirements.txt"},
                    {"SPDXID": "SPDXRef-kafka", "name": "confluent-kafka", "component_id": "comp-events"},
                ],
            },
        )
    )

    res = extract_declarations(view, REF, Limits())
    assert res.gaps == ()

    stores = {f.attributes["name"]: f for f in res.facts if f.kind is FactKind.DATA_STORE}
    assert stores["psycopg2-binary"].attributes["store_type"] == "sql"
    assert stores["redis"].attributes["store_type"] == "cache"
    assert stores["confluent-kafka"].attributes["store_type"] == "queue"

    externals = {f.attributes["name"]: f for f in res.facts if f.kind is FactKind.EXTERNAL_ENTITY}
    (stripe,) = [item.attributes for name, item in externals.items() if "stripe" in name]
    assert (stripe["ecosystems"], stripe["manifests"]) == (
        ("pypi",), ("billing/requirements.txt", "jobs/requirements.txt"))
    assert externals["auth0-python"].attributes["ecosystems"] == ()
    assert externals["auth0-python"].attributes["entity_type"] == "idp"
    assert externals["stripe"].attributes["entity_type"] == "third_party_api"
    # SPDX citations must be run_artifact citations carrying the package SPDXID locator
    assert externals["stripe"].evidence[0].kind == "run_artifact"
    assert externals["stripe"].evidence[0].locator == "SPDXRef-stripe"

    boundaries = {f.attributes["boundary_kind"] for f in res.facts if f.kind is FactKind.BOUNDARY_HINT}
    assert boundaries == {BoundaryKind.STORAGE.value, BoundaryKind.SUPPLY_CHAIN.value}

    mit_gaps = [f for f in res.facts if f.kind is FactKind.MITIGATION_HINT]
    assert len(mit_gaps) == 2
    assert all(f.attributes["state_hint"] == MitigationState.GAP_IDENTIFIED.value for f in mit_gaps)

    assumptions = [f for f in res.facts if f.kind is FactKind.ASSUMPTION_HINT]
    assert len(assumptions) == 2
    assert all(f.attributes["category"] == AssumptionCategory.EXTERNAL_DEPENDENCY.value for f in assumptions)
    assert all(f.attributes["state"] == AssumptionState.UNVERIFIED_STATIC_SCOPE.value for f in assumptions)


def test_target_documents_enforce_declared_basis_supplied_document_and_never_evidence_found() -> None:
    doc_path = "docs/security-architecture.md"
    api_path = "openapi/public-v1.yaml"
    view = FakeEvidenceView().add(
        record(
            "job_target_catalog",
            "target_documents",
            "document",
            "doc:sec-arch",
            {
                "path": doc_path,
                "component_id": "comp-core",
                "roles": [{"name": "Tenant Admin", "kind": "administrator", "trust_level": "privileged"}],
                "data_stores": [{"name": "CustomerLedgerDB", "store_type": "sql"}],
                "external_systems": [{"name": "CorporateOkta", "entity_type": "idp"}],
                "assets": [{"name": "MasterSigningKey", "asset_kind": "cryptographic_key", "sensitivity": "restricted"}],
                "assumptions": [{"category": "deployment", "statement": "Ingress terminates mTLS at Envoy"}],
                # Hostile/optimistic target-owned control claim: must NEVER become MITIGATION_HINT evidence_found!
                "controls": [{"name": "WAF blocks all SQLi", "statement": "All SQL injection is mitigated by WAF"}],
            },
            at=span(doc_path, 1, 40),
        ),
        record(
            "job_target_catalog",
            "target_documents",
            "api_operation",
            "doc:openapi:health",
            {"path": api_path, "operation_id": "getPublicStatus", "auth": "none"},
            at=span(api_path, 10, 20),
        ),
    )

    res = extract_declarations(view, REF, Limits())
    assert res.facts
    for fact in res.facts:
        # Trust invariant: EVERY fact and citation from target_documents is Basis.DECLARED with supplied_document
        assert fact.basis is Basis.DECLARED
        assert all(ev.basis is Basis.DECLARED for ev in fact.evidence)
        assert fact.attributes["supplied_document"] in {doc_path, api_path}
        assert not (
            fact.kind is FactKind.MITIGATION_HINT
            and fact.attributes.get("state_hint") == MitigationState.EVIDENCE_FOUND.value
        )

    kinds = {fact.kind for fact in res.facts}
    assert kinds == {
        FactKind.ROLE_HINT,
        FactKind.DATA_STORE,
        FactKind.EXTERNAL_ENTITY,
        FactKind.ASSET_HINT,
        FactKind.ASSUMPTION_HINT,
    }
    assumptions = [f for f in res.facts if f.kind is FactKind.ASSUMPTION_HINT]
    assert len(assumptions) == 2
    assert all(f.attributes["declared_state"] == "declared" for f in assumptions)
    assert all(f.attributes["state"] == AssumptionState.UNVERIFIED_STATIC_SCOPE.value for f in assumptions)


def test_symbols_tags_ci_and_static_observations_emit_grounded_hints() -> None:
    view = FakeEvidenceView().add(
        record(
            "job_target_catalog",
            "declaration_symbols",
            "symbol",
            "sym:admin_rbac",
            {"symbol": "require_admin_rbac", "component_id": "comp-admin"},
            at=span("src/auth/rbac.py", 12),
        ),
        record(
            "job_target_catalog",
            "declaration_symbols",
            "symbol",
            "sym:user_repo",
            {"symbol": "UserPiiRepository", "component_id": "comp-users"},
            at=span("src/db/users_repo.py", 30),
        ),
        record(
            "job_security_tagging",
            "tag_assignments",
            "tag_assignment",
            "tag:jwt_secret",
            {"symbol": "load_signing_private_key", "tag": "crypto.private_key", "component_id": "comp-auth"},
            at=span("src/auth/keys.py", 8),
        ),
        record(
            "job_ci_configuration_analysis",
            "ci_observations",
            "ci_observation",
            "ci:obs:release",
            {"workflow": "release.yml", "runner": "ubuntu-latest", "permissions": "contents: write", "registry": "ghcr.io"},
            at=span(".github/workflows/release.yml", 1),
        ),
        record(
            "job_ci_configuration_analysis",
            "ci_findings",
            "ci_finding",
            "ci:find:unpinned",
            {"rule_id": "ci.unpinned_action", "summary": "Third-party GitHub Action is not pinned to a commit SHA"},
            at=span(".github/workflows/release.yml", 24),
        ),
        record(
            "job_evidence_collection",
            "static_tool_observations",
            "observation",
            "obs:secret:1",
            {"rule_id": "gitleaks.aws-access-token", "category": "secret", "summary": "Hardcoded AWS token"},
            at=span("src/config/dev.env", 4),
        ),
        record(
            "job_evidence_collection",
            "static_tool_observations",
            "observation",
            "obs:sast:sqli",
            {"rule_id": "semgrep.raw-sql", "cwe": "CWE-89", "summary": "Unparameterized SQL query construction"},
            at=span("src/db/raw.py", 55),
        ),
    )

    res = extract_declarations(view, REF, Limits())
    roles = [f for f in res.facts if f.kind is FactKind.ROLE_HINT]
    role_kinds = {f.attributes["role_kind"] for f in roles}
    assert RoleKind.PRIVILEGED_ADMINISTRATOR.value in role_kinds
    assert RoleKind.BUILD_AUTOMATION.value in role_kinds

    assets = [f for f in res.facts if f.kind is FactKind.ASSET_HINT]
    asset_kinds = {f.attributes["asset_kind"]: f for f in assets}
    assert asset_kinds[AssetKind.CRYPTOGRAPHIC_MATERIAL.value].attributes["sensitivity"] == AssetSensitivity.RESTRICTED_SECRET.value
    assert asset_kinds[AssetKind.CREDENTIAL_SECRET.value].basis is Basis.OBSERVED_SYNTAX
    assert asset_kinds[AssetKind.APPLICATION_DATA.value].attributes["sensitivity"] == AssetSensitivity.CONFIDENTIAL.value

    mit_by_rule = {f.attributes.get("rule_id"): f for f in res.facts if f.kind is FactKind.MITIGATION_HINT}
    assert mit_by_rule["ci.unpinned_action"].attributes["stride_hints"] == (
        Stride.TAMPERING.value, Stride.ELEVATION_OF_PRIVILEGE.value,
    )
    assert mit_by_rule["gitleaks.aws-access-token"].attributes["stride_hints"] == (
        Stride.INFORMATION_DISCLOSURE.value, Stride.SPOOFING.value,
    )
    assert Stride.TAMPERING.value in mit_by_rule["semgrep.raw-sql"].attributes["stride_hints"]


def _key_hit(name: str, path: str, *, rule: str = "generic-api-key") -> EvidenceRecord:
    return record("job_evidence_collection", "static_tool_observations", "tool_observation", name,
                  {"tool_id": "tool-gitleaks", "native_rule_id": rule, "category": "secret_detection"},
                  at=span(path, 4))


def _secret_paths(result) -> set[str]:
    return {fact.attributes["path"] for fact in result.facts if fact.kind is FactKind.ASSET_HINT}


def test_a_generic_key_hit_on_an_ordinary_code_name_is_no_secret_material_but_stays_a_finding() -> None:
    def native(match: str) -> dict:
        return {"RuleID": "generic-api-key", "Match": match}

    view = FakeEvidenceView().add(
        _key_hit("obs:name", "src/input.cpp"), _key_hit("obs:quoted", "src/settings.cpp"),
        _key_hit("obs:config", "conf/app.ini"), _key_hit("obs:unread", "src/other.cpp"),
        _key_hit("obs:other-rule", "src/keys.cpp", rule="private-key"))
    view.set_native_results("obs:name", native("keyForward = REDACTED;"))
    view.set_native_results("obs:quoted", native('clientSecret, "REDACTED"'))
    view.set_native_results("obs:config", native("api_key = REDACTED"))
    view.set_native_results("obs:other-rule", native("keyForward = REDACTED;"))

    result = extract_declarations(view, REF, Limits())

    assert _secret_paths(result) == {"src/settings.cpp", "conf/app.ini", "src/other.cpp", "src/keys.cpp"}
    findings = [fact for fact in result.facts if fact.kind is FactKind.MITIGATION_HINT]
    assert "src/input.cpp" in {fact.attributes["path"] for fact in findings}
    assert {fact.attributes["stride_hints"] for fact in findings} == {
        (Stride.INFORMATION_DISCLOSURE.value, Stride.SPOOFING.value)}
    gaps = {gap["scope_id"]: gap["reason"] for gap in result.gaps}
    assert gaps["declarations.generic_key.ordinary_code"].startswith("1 of 4 generic-api-key hits are not counted")
    assert gaps["declarations.generic_key.unchecked"].startswith("1 generic-api-key hits in program source")


def test_the_index_view_reads_the_scanner_result_behind_a_key_hit(tmp_path) -> None:
    run = Run(tmp_path)
    payload = observed(run.root, "keyForward = REDACTED;")
    shard = run.shard("job_evidence_collection", "observations", "gitleaks", [
        entity(EntityKind.TOOL_OBSERVATION, "hit", payload, name="generic-api-key", line=4, path="src/input.cpp")])
    run.accept("job_evidence_collection", [shard])
    run.accept_catalog()

    result = extract_declarations(run.view(), REF, Limits())

    assert _secret_paths(result) == set()
    assert "declarations.generic_key.ordinary_code" in {gap["scope_id"] for gap in result.gaps}


def test_owasp_workbench_and_control_gaps_emit_pass_partial_fail_mitigations_and_assumptions() -> None:
    view = FakeEvidenceView().add_owasp(
        "component-classification",
        _owasp_record("component-classification", "comp-auth-cls", {
            "component_id": "comp-auth",
            "component_name": "AuthService",
            "classifications": ["authentication", "session_token"],
            "role_kind": "authenticated_user",
            "summary": "Handles JWT authentication and session issuance",
        }),
    ).add_owasp(
        "control-result",
        _owasp_record("control-result", "cr-pass", {
            "control_id": "ASVS-V2.1.1",
            "component_id": "comp-auth",
            "outcome": "pass",
            "summary": "Argon2id password hashing verified",
        }),
        _owasp_record("control-result", "cr-partial", {
            "control_id": "ASVS-V3.3.1",
            "component_id": "comp-auth",
            "status": "partial",
            "summary": "Logout invalidates access token cookie but refresh rotation is incomplete",
        }),
        _owasp_record("control-result", "cr-fail", {
            "control_id": "ASVS-V4.1.3",
            "component_id": "comp-admin",
            "verdict": "fail",
            "summary": "Admin endpoint missing tenant-level authorization check",
        }),
    ).add_owasp(
        "finding-package",
        _owasp_record("finding-package", "fp-001", {
            "control_id": "ASVS-V5.3.4",
            "component_id": "comp-db",
            "summary": "String-concatenated SQL query in reporting endpoint",
        }),
    ).add_artifact(
        _artifact_record(
            "job_owasp_control_assessment",
            "owasp_control_gaps",
            "data/jobs/job_owasp_control_assessment/attempts/attempt_0001/artifacts/owasp-control-gaps/gaps.json",
            {"gaps": [{"id": "cg-001", "control_id": "ASVS-V7.1.1", "component_id": "comp-audit",
                       "summary": "Security login failures are not logged"}]},
        )
    )

    res = extract_declarations(view, REF, Limits())
    assert res.gaps == ()

    # Every OWASP citation uses cite_artifact (kind == "run_artifact") with record locator
    for fact in res.facts:
        for ev in fact.evidence:
            assert ev.kind == "run_artifact"
            assert ev.locator is not None

    mit_by_ctrl = {f.attributes.get("control_id"): f for f in res.facts if f.kind is FactKind.MITIGATION_HINT}
    assert mit_by_ctrl["ASVS-V2.1.1"].basis is Basis.VERIFIED_SEMANTIC
    assert mit_by_ctrl["ASVS-V2.1.1"].attributes["state_hint"] == MitigationState.EVIDENCE_FOUND.value
    assert mit_by_ctrl["ASVS-V3.3.1"].attributes["state_hint"] == MitigationState.PARTIALLY_MITIGATED.value
    assert mit_by_ctrl["ASVS-V4.1.3"].attributes["state_hint"] == MitigationState.GAP_IDENTIFIED.value
    assert mit_by_ctrl["ASVS-V5.3.4"].attributes["state_hint"] == MitigationState.GAP_IDENTIFIED.value
    assert mit_by_ctrl["ASVS-V7.1.1"].attributes["state_hint"] == MitigationState.GAP_IDENTIFIED.value

    assump_by_ctrl = {
        f.attributes.get("control_id"): f
        for f in res.facts
        if f.kind is FactKind.ASSUMPTION_HINT and f.attributes.get("control_id")
    }
    assert assump_by_ctrl["ASVS-V2.1.1"].attributes["state"] == AssumptionState.EVIDENCE_SUPPORTED.value
    assert assump_by_ctrl["ASVS-V4.1.3"].attributes["state"] == AssumptionState.CONTRADICTED_BY_EVIDENCE.value


def test_partial_upstream_and_bounds_emit_structured_producer_gaps() -> None:
    view = FakeEvidenceView()
    for idx in range(4):
        view.add(record(
            "job_evidence_collection",
            "static_tool_observations",
            "observation",
            f"obs:{idx}",
            {"rule_id": f"rule.{idx}", "summary": f"SQL injection finding {idx}"},
            at=span("src/app.py", idx + 1),
        ))
    view.set_status("job_evidence_collection", "static_tool_observations", InputState.PARTIAL,
                    coverage="partial", upstream_gap_count=2)
    for idx in range(3):
        view.add_owasp("control-result", _owasp_record(
            "control-result", f"cr-{idx}", {"control_id": f"ASVS-V2.1.{idx + 1}", "outcome": "fail", "summary": "gap"},
        ))

    limits = Limits(max_query_rows=2, max_owasp_records=2, max_declaration_records=3)
    res = extract_declarations(view, REF, limits)
    assert len(res.facts) == 3
    # Deterministic sort check: (fact.kind.value, canonical_sha256(fact.native_identity))
    sort_keys = [(f.kind.value, canonical_sha256(f.native_identity)) for f in res.facts]
    assert sort_keys == sorted(sort_keys)

    codes_and_scopes = {(g["code"], g["scope_id"]) for g in res.gaps}
    assert ("producer_reported_gap", "job_evidence_collection/static_tool_observations") in codes_and_scopes
    # The two read settings are batch sizes: only the bound on published facts cuts, and it counts.
    assert {scope for code, scope in codes_and_scopes if code == "truncated"} == {"declarations.max_declaration_records"}
    assert any("were left out" in g["reason"] for g in res.gaps if g["code"] == "truncated")
    read = {(row.producer, row.output_kind): row.records_read for row in res.ledger}
    assert read[("job_evidence_collection", "static_tool_observations")] == 4
    assert read[("job_owasp_control_assessment", "owasp_workbench")] == 3


def test_extract_declarations_end_to_end_over_real_index_evidence_view_resolves_all_citations(tmp_path: Path) -> None:
    run = Run(tmp_path)
    doc_entity = entity(
        EntityKind.DOCUMENT_RECORD,
        "doc-arch",
        {
            "path": "docs/threat-notes.md",
            "roles": [{"name": "Operator", "kind": "operator"}],
            "assumptions": [{"category": "crypto", "statement": "TLS 1.3 enforced on ingress"}],
        },
        name="threat-notes.md",
        line=5,
        path="docs/threat-notes.md",
    )
    sym_entity = entity(
        EntityKind.SYMBOL,
        "sym-auth",
        {"symbol": "verify_admin_session_token", "component_id": "comp-web"},
        name="verify_admin_session_token",
        line=18,
        path="src/auth.c",
    )
    run.accept_catalog(documents=[doc_entity], analysis=[sym_entity])

    owasp_shard = run.root / "data" / "indexes" / "owasp" / "control-result" / "shard-0000.json"
    atomic_json(owasp_shard, {
        "schema": "appsec-review/owasp-index-shard/1",
        "family": "control-result",
        "target_snapshot": "target-sha256:" + "7" * 64,
        "records": [{"id": "cr-1", "control_id": "ASVS-V2.2.1", "outcome": "pass", "summary": "Anti-automation active"}],
    })
    run.accept_artifacts("job_owasp_control_assessment", [owasp_shard])

    with admitted(run):
        view = run.view()
        res = extract_declarations(view, REF, Limits())
        assert res.facts
        assert all(view.resolves(ev) for fact in res.facts for ev in fact.evidence)


def _claims(*results: dict) -> dict:
    view = FakeEvidenceView().add_owasp("component-classification", _owasp_record(
        "component-classification", "cls", {"component_id": "comp-a", "classifications": ["session"]}))
    view.add_owasp("control-result", *(
        _owasp_record("control-result", f"cr-{number}", {"control_id": f"V{number}", "row_id": f"row-{number}", "component_id": "comp-a", **row})
        for number, row in enumerate(results)))
    (fact,) = [item for item in extract_declarations(view, REF, Limits(max_owasp_records=1)).facts
               if item.kind is FactKind.ASSUMPTION_HINT and item.native_identity[0] == "owasp_component_assumption"]
    return dict(fact.attributes)


def test_a_component_asset_names_the_files_to_compile_that_only_its_project_names() -> None:
    def view(**components: str | None) -> FakeEvidenceView:
        found = FakeEvidenceView().add_owasp("component-classification", *(_owasp_record(
            "component-classification", f"cls-{key}", {"component_id": key, "classifications": ["session"]})
            for key in components))
        return found.add(*(record("job_target_catalog", "components", EntityKind.COMPONENT.value, f"ent:{key}",
                                  {"component_id": key, "manifest": manifest}) for key, manifest in components.items()))

    def sources(found: FakeEvidenceView, attribute: str = "component_sources") -> dict[str, object]:
        return {fact.attributes["component_id"]: fact.attributes.get(attribute)
                for fact in extract_declarations(found, REF, Limits()).facts
                if fact.kind is FactKind.ASSET_HINT and fact.native_identity[0] == "owasp_component_asset"}

    def project(path: str | None, *files: str, open_names: tuple[str, ...] = ()) -> BuildProject:
        return BuildProject("unit-a", str(path), path, files, record(
            "job_target_catalog", "catalog_documents", "build_target", f"ent:{path}"), open_names=open_names)

    shown = view(one="one/one.vcxproj", two="two/two.vcxproj", three="three.sln", four=None).add_build_project(
        project("one/one.vcxproj", "one/b.CPP", "one/a.cpp", "one/a.h", "shared/log.cpp"),
        project("one/one.vcxproj", "one/a.cpp"),  # the same project, read for another configuration
        project("two/two.vcxproj", "two/only.h", "shared/log.cpp"), project(None, "four/a.cpp"))
    assert sources(shown) == {"one": ("one/a.cpp", "one/b.CPP"), "two": None, "three": None, "four": None}
    assert set(sources(shown, "open_paths").values()) == {None}
    assert sources(view(one="one/one.vcxproj")) == {"one": None}

    # The catalog drops an entry whose case differs and one with a macro; the project's text still has them.
    listed = {"one": ("a.cpp", r"..\shared\log.cpp", r"..\shared\zip.cpp"),
              "two": ("b.cpp", r"..\Shared\Log.cpp", r"$(SolutionDir)shared\zip.cpp")}
    document = {"targets": [{"build_unit_id": "unit-a", "build_system": "msbuild", "build_points": [
        {"kind": "project", "name": name, "descriptor": f"{name}/{name}.vcxproj", "sources": found} for name, found in (
            ("one", ["one/a.cpp", "shared/log.cpp", "shared/zip.cpp"]), ("two", ["two/b.cpp"]))],
        "descriptor_package": {"documents": [{"path": f"{name}/{name}.vcxproj", "content": "<Project><ItemGroup>" + "".join(
            f'<ClCompile Include="{item}" />' for item in items) + "</ItemGroup></Project>"}
            for name, items in listed.items()]}}]}
    read_view = view(one="one/one.vcxproj", two="two/two.vcxproj").add_build_project(*read_build_projects(document, record(
        "job_target_catalog", "catalog_documents", "build_target", "ent:documents")))
    assert sources(read_view) == {"one": ("one/a.cpp", "shared/zip.cpp"), "two": ("two/b.cpp",)}
    assert sources(read_view, "open_paths") == {"one": ("shared/zip.cpp",), "two": None}

    # A project has the files it names. An entry of another one that could not be followed may name them too.
    open_view = view(one="one/one.vcxproj", two="two/two.vcxproj").add_build_project(
        project("one/one.vcxproj", "one/a.cpp", "one/Log.cpp", open_names=("one/*",)),
        project("two/two.vcxproj", "two/b.cpp", "two/deep/c.cpp", open_names=("log.cpp",)),
        project("three/three.vcxproj", open_names=("two/deep/*",)))
    named = {"one": ("one/Log.cpp", "one/a.cpp"), "two": ("two/b.cpp", "two/deep/c.cpp")}
    assert sources(open_view) == named
    assert sources(open_view, "open_paths") == {"one": ("one/Log.cpp",), "two": ("two/deep/c.cpp",)}
    open_view.add_build_project(project("four/four.vcxproj", open_names=("*",)))
    assert sources(open_view) == sources(open_view, "open_paths") == named


def test_an_asset_in_a_file_another_project_may_have_too_says_so() -> None:
    def open_paths(*open_names: str) -> object:
        view = FakeEvidenceView().add(record("job_target_catalog", "declaration_symbols", "symbol", "sym:1", {
            "symbol": "UserPiiRepository", "component_id": "one"}, at=span("one/a.cpp", 3)))
        view.add(record("job_target_catalog", "components", EntityKind.COMPONENT.value, "ent:one", {
            "component_id": "one", "manifest": "one/one.vcxproj"}))
        view.add_build_project(*(BuildProject("unit-a", path, path, files, record(
            "job_target_catalog", "catalog_documents", "build_target", f"ent:{path}"), open_names=names)
            for path, files, names in (("one/one.vcxproj", ("one/a.cpp",), ("one/*",)), ("two/two.vcxproj", (), open_names))))
        (fact,) = [item for item in extract_declarations(view, REF, Limits()).facts if item.kind is FactKind.ASSET_HINT]
        return fact.attributes.get("open_paths")

    assert open_paths("a.cpp") == ("one/a.cpp",)
    assert open_paths() is open_paths("b.cpp") is None


@pytest.mark.parametrize("path, component, projects, expected", [
    ("one/a.h", None, {"one": (("one/a.cpp",), ()), "two": ((), ("a.h",))}, True),
    ("one/a.h", None, {"one": (("one/a.cpp",), ("one/*",)), "two": ((), ("b.h",))}, False),
    ("one/a.h", None, {"one": (("one/b.cpp",), ("one/*",))}, True),
    ("one/a.cs", "one", {"one": ((), ("one/*.cs",))}, False),
    ("one/a.cs", "one", {"one": ((), ("one/*.cs",)), "two": ((), ("one/*.cs",))}, True),
    ("one/a.py", None, {"two": ((), ("*",))}, False),
    ("one/a.md", None, {"two": ((), ("*",))}, False),
], ids=["header", "header-of-the-only-one", "header-of-nobody", "own-folder", "own-folder-and-another", "script", "document"])
def test_a_source_file_no_project_names_is_open_to_a_further_project_that_could(
        path: str, component: str | None, projects: dict[str, tuple[tuple[str, ...], tuple[str, ...]]],
        expected: bool) -> None:
    view = FakeEvidenceView().add(
        record("job_target_catalog", "declaration_symbols", "symbol", "sym:1", {
            "symbol": "UserPiiRepository", **({"component_id": component} if component else {})}, at=span(path, 3)),
        *(record("job_target_catalog", "components", EntityKind.COMPONENT.value, f"ent:{name}", {
            "component_id": name, "manifest": f"{name}/{name}.proj"}) for name in projects))
    view.add_build_project(*(BuildProject("unit-a", name, f"{name}/{name}.proj", files, record(
        "job_target_catalog", "catalog_documents", "build_target", f"ent:{name}"), open_names=names)
        for name, (files, names) in projects.items()))
    (fact,) = [item for item in extract_declarations(view, REF, Limits()).facts if item.kind is FactKind.ASSET_HINT]
    assert fact.attributes.get("open_paths") == ((path,) if expected else None)


def test_a_component_nobody_assessed_is_not_said_to_satisfy_its_controls() -> None:
    unassessed = {"assessment_mode": "not_assessed", "control_status": "not_assessed"}
    for rows in ((), (unassessed, unassessed)):
        claim = _claims(*rows)
        assert claim["declared_state"] == "unverified"
        assert "was not assessed" in claim["statement"] and f"({len(rows)} control results" in claim["statement"]


def test_a_component_satisfies_its_controls_only_when_every_result_says_so() -> None:
    satisfied = {"assessment_mode": "independent", "control_status": "satisfied"}
    ruled_out = {"assessment_mode": "independent", "control_status": "not_assessed", "applicability": "not_applicable"}
    claim = _claims(satisfied, ruled_out)
    assert claim["declared_state"] == "verified" and "satisfies applicable controls" in claim["statement"]
    mixed = _claims(satisfied, {"assessment_mode": "independent", "control_status": "not_assessed"})
    assert mixed["declared_state"] == "unverified"
    assert "1 of 2 control results" in mixed["statement"] and "is not shown to satisfy" in mixed["statement"]
    unfit = _claims(satisfied, {"assessment_mode": "independent", "control_status": "not_applicable"})
    assert unfit["declared_state"] == "unverified" and "1 not_applicable" in unfit["statement"]


def test_symbols_beyond_one_batch_give_the_facts_of_a_single_read() -> None:
    view = FakeEvidenceView().add(*(
        record("job_target_catalog", "declaration_symbols", "symbol", f"ent:{number:03d}",
               {"qualified_name": f"net.mod{number % 3}.login_{number}", "symbol_kind": "function"},
               name=f"login_{number}", at=span(f"net/mod{number % 3}.py", number + 1)) for number in range(40)))
    once = extract_declarations(view, REF, Limits(max_evidence_refs_per_element=4))
    batched = extract_declarations(view, REF, Limits(max_evidence_refs_per_element=4, max_query_rows=3))
    assert once.facts and batched.facts == once.facts
    assert not [gap for gap in batched.gaps if gap["code"] == "truncated"]
    assert {row.records_read for row in batched.ledger if row.output_kind == "declaration_symbols"} == {40}


def test_an_asset_carries_what_the_builds_recorded_about_the_places_it_cites() -> None:
    view = FakeEvidenceView().add(*(
        record("job_target_catalog", "declaration_symbols", "symbol", f"sym:{line}", {"symbol": "UserPiiRepository"},
               at=span("shared/login.cpp", line)) for line in (3, 9)))
    presence = BuildPresence(contained=("scope-s",), excluded=("scope-c",))
    for line in (3, 9):
        view.add_build_presence(("shared/login.cpp", line, line), presence)

    facts = extract_declarations(view, REF, Limits()).facts
    (asset,) = [fact for fact in facts if fact.kind is FactKind.ASSET_HINT]
    assert len(asset.evidence) == 2
    assert [dict(item) for item in asset.attributes["build_presence"]] == [
        {"path": "shared/login.cpp", "contained": ("scope-s",), "excluded": ("scope-c",), "unknown": {}, "proven": ()}]


@pytest.mark.parametrize("batch", (1, 100))
def test_an_asset_keeps_the_files_and_build_records_of_places_it_has_no_room_to_cite(batch: int) -> None:
    paths = [f"shared/part{number}.cpp" for number in range(5)]
    view = FakeEvidenceView().add(*(
        record("job_target_catalog", "declaration_symbols", "symbol", f"sym:{path}",
               {"symbol": "UserPiiRepository", "component_id": "component:shared"}, at=span(path, 7)) for path in paths))
    for path in paths:
        view.add_build_presence((path, 7, 7), BuildPresence(contained=("scope-s",)))

    facts = extract_declarations(view, REF, Limits(max_evidence_refs_per_element=2, max_query_rows=batch)).facts
    (asset,) = [fact for fact in facts if fact.kind is FactKind.ASSET_HINT]
    cited = {str(ref.locator).split(":")[0] for ref in asset.evidence}
    assert len(cited) == 2 and asset.attributes["uncited_paths"] == tuple(sorted(set(paths) - cited))
    assert [item["path"] for item in asset.attributes["build_presence"]] == paths


def test_an_available_input_without_records_is_a_named_gap() -> None:
    view = FakeEvidenceView().set_status("job_security_tagging", "tag_assignments", InputState.READ)
    result = extract_declarations(view, REF, Limits())
    assert [gap["code"] for gap in result.gaps if gap["scope_id"] == "job_security_tagging/tag_assignments"] == [
        "empty_result"]


def test_tag_hints_belong_to_the_components_their_subject_names() -> None:
    def tag(entity_id: str, path: str, **subject) -> EvidenceRecord:
        return record("job_security_tagging", "tag_assignments", "tag_assignment", entity_id, {
            "tag": "surface:authn:session", "subject": {"kind": "code_location", "path": path, **subject},
        }, at=span(path, 4))

    view = FakeEvidenceView().add(
        tag("t-owned", "src/one.cpp", component_id="component:0001"),
        tag("t-shared", "src/both.cpp", component_id=None, component_ownership="shared",
            component_candidates=["component:0002", "component:0003"]),
        tag("t-unowned", "src/none.cpp", component_id=None, component_candidates=["component:0004"]))
    roles = [fact for fact in extract_declarations(view, REF, Limits()).facts if fact.kind is FactKind.ROLE_HINT]
    assert {(fact.attributes["component_id"], fact.attributes["path"]) for fact in roles} == {
        ("component:0001", "src/one.cpp"), ("component:0002", "src/both.cpp"), ("component:0003", "src/both.cpp"),
        (None, "src/none.cpp")}
