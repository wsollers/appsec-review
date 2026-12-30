"""Lead coverage: every observation producer is a lead family or a documented non-lead; secrets never leak.

The ``secret`` family (gitleaks) was missing, so a seeded hard-coded key stopped at ``observed``. These tests pin
the family, the explicit producer decision table, the unmapped-scanner gap, and the rule that no credential
literal reaches a lead menu, a package, a view or a published file.
"""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import re
from typing import Any

import jsonschema
import pytest

from appsec_review.config.risk_exceptions import parse_risk_exceptions
from appsec_review.generic_key_hits import ORDINARY_CODE_REASON
from appsec_review.jobs.job_evidence_collection.adapters import adapter_registry
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, SourceLocation, write_manifest,
)
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.retrieval.observations import classify
from appsec_review.review import lead_families
from appsec_review.review.lead_families import (
    CLASS_FAMILY, FAMILIES, FAMILY_PRODUCERS, FAMILY_RULES, NOT_A_LEAD_CLASSES, OBSERVATION_PRODUCERS,
    collect_leads, non_lead_key, observation_family, producer_decision, lead_priority_key,
)
from appsec_review.review.excluded_leads import excluded_leads_document
from appsec_review.review.package_view import ViewLimits, build_view
from appsec_review.review.packages import (
    OBLIGATIONS, PackageSettings, assemble_packages, cluster_leads, publish_packages, reviewable_leads,
)
from appsec_review.review.repeated_patterns import MIN_GROUP_SIZE, group_repeated_patterns
from appsec_review.review.risk_exceptions import ExceptionPolicy
from appsec_review.review.sast_accounting import build_sast_alert_accounting
from appsec_review.review.scope import PRODUCERS, accept_manifest
from appsec_review.review.secret_redaction import redact_message_for_request, redact_source_line
from appsec_review.storage import file_sha256
from tests.fixtures.inference_review.builder import FIXTURE_SECRET, SNAPSHOT, build_accepted_index_set

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "docs" / "schemas" / "review-packages.schema.json").read_text(encoding="utf-8"))
LIMITS = ViewLimits(48 * 1024, 160, 6)


@pytest.fixture(scope="module")
def secret_run(tmp_path_factory):
    return build_accepted_index_set(tmp_path_factory.mktemp("lead-coverage-secret"), secrets=True)


@pytest.fixture(scope="module")
def leaky_run(tmp_path_factory):
    """A gitleaks row that wrongly carries the raw match in several fields (a producer fault)."""
    extra = {"message": f"Detected a key {FIXTURE_SECRET} in config", "Match": f"kApiKey = {FIXTURE_SECRET}",
             "raw": {"secret": FIXTURE_SECRET}, "native_rule_id": f"rule-{FIXTURE_SECRET}"}
    return build_accepted_index_set(tmp_path_factory.mktemp("lead-coverage-leaky"), secrets=True, secret_extra=extra)


def _secret_package(assembly, fixture) -> dict:
    [document] = [item.document() for item in assembly.packages
                  if item.kind == "finding_lead" and fixture.ids["secret_key"] in item.lead_ids]
    return document


# --------------------------------------------------------------------------------------------- the secret family


def test_gitleaks_observation_becomes_a_secret_lead_with_the_menu_entry(secret_run) -> None:
    collection = collect_leads(accept_manifest(secret_run.run_root))
    [lead] = [item for item in collection.leads if item.family == "secret"]
    assert lead.observation_id == secret_run.ids["secret_key"]
    assert (lead.scanner, lead.rule_id) == ("tool-gitleaks", "generic-api-key")    # the entity name restores the id
    assert (lead.path, lead.start_line, lead.location_exact) == ("native/src/config.cpp", 2, True)
    assert (lead.reported_severity, lead.severity_basis, lead.native_severity) == ("unknown", "no-native-severity", None)
    assert lead.rule_cwe == ("CWE-798",) and lead.severity_rule == "appsec-review/lead-family/secret/1"
    assert collection.available["secret"] is True
    assert not [gap for gap in collection.gaps if gap.producer == "unmapped_observations"]


def test_secret_lead_is_admitted_by_default_and_packaged_with_its_obligations(secret_run) -> None:
    assembly = assemble_packages(accept_manifest(secret_run.run_root))
    package = _secret_package(assembly, secret_run)
    jsonschema.Draft202012Validator(SCHEMA).validate(package)
    entry = package["lead_menu"][0]
    assert entry["lead_family"] == "secret" and entry["reported_severity"] == "unknown"
    assert entry["admission_reasons"] == ["reported_severity"] and entry["location_exact"] is True
    assert (entry["scanner"], entry["rule_id"]) == ("tool-gitleaks", "generic-api-key")
    assert package["evidence"][0]["resolution"] == "source_line"
    assert package["scope"]["component_id"] == "component:0002"
    assert package["proof_obligations"] == sorted(item.value for item in OBLIGATIONS["secret"])
    audit = assembly.manifest["audit"]["lane_a"]
    assert audit["status"] == "passed" and audit["by_family"]["secret"] == {"critical": 0, "high": 0, "unknown": 1}
    assert assembly.manifest["audit"]["families_available"]["secret"] is True


@pytest.mark.parametrize(("match", "kept"), [("kApiKey = REDACTED;", False), ('kApiKey, "REDACTED"', True)])
def test_a_key_hit_on_an_ordinary_code_name_is_listed_with_its_reason_and_not_reviewed(
        secret_run, tmp_path, monkeypatch, match, kept) -> None:
    monkeypatch.setattr(lead_families, "native_results",
                        lambda _root, _payload, _cache: ({"RuleID": "generic-api-key", "Match": match},))
    scope, key = accept_manifest(secret_run.run_root), secret_run.ids["secret_key"]
    collection = collect_leads(scope)
    assert (key in {lead.observation_id for lead in collection.leads}) is kept
    assert collection.available["secret"] is True

    assembly = assemble_packages(scope, collection=collection)
    publish_packages(assembly, tmp_path / "out")      # the manifest validates against the published schema
    [entry] = [item for item in assembly.manifest["admission"] if item["lead_id"] == key]
    if kept:
        assert not collection.excluded and "exclusion" not in entry
        return
    [excluded] = collection.excluded
    assert (excluded.lead.observation_id, excluded.reason, excluded.detail) == (
        key, "ordinary_code", ORDINARY_CODE_REASON)
    assert (entry["status"], entry["residual_coverage"], entry["exclusion"], entry["exclusion_detail"]) == (
        "not_admitted", "outside_review_scope", "ordinary_code", ORDINARY_CODE_REASON)
    assert assembly.manifest["counts"]["dispositions"]["leads"]["ordinary_code"] == 1
    assert not [package for package in assembly.packages if key in package.lead_ids]


def test_repository_lane_settings_admit_critical_and_high_and_assess_the_rest() -> None:
    """T-5029: a secret lead (reported unknown) enters lane A through its assessed severity, never by default."""
    from appsec_review.config import load_config
    settings = load_config(ROOT / "appsec-review.toml").job("job_inference_security_review").typed_settings
    assert PackageSettings.from_review_settings(settings).admit_severities == ("critical", "high")
    assert settings.lanes.lead_admission_kev is True and 0.0 < settings.lanes.lead_budget_share < 1.0


def test_absent_secret_producer_is_a_named_gap_not_an_empty_family(tmp_path) -> None:
    fixture = build_accepted_index_set(tmp_path, secrets=True, omit=("gitleaks",))
    assembly = assemble_packages(accept_manifest(fixture.run_root))
    assert assembly.manifest["audit"]["families_available"]["secret"] is False
    gap = next(item for item in assembly.manifest["gaps"] if item["producer"] == "secret")
    assert gap["state"] == "missing" and "secret_scanner" in gap["reason"] and "not absent" in gap["reason"]


def test_default_fixture_has_no_secret_or_config_producer_and_says_so(tmp_path) -> None:
    fixture = build_accepted_index_set(tmp_path)
    audit = assemble_packages(accept_manifest(fixture.run_root)).manifest["audit"]
    assert audit["families_available"]["secret"] is False and audit["families_available"]["config_scanner"] is False


# ----------------------------------------------------------------------------------- the producer decision table


def _evidence_tools() -> set[str]:
    return set(adapter_registry())


# The category each evidence-collection parser emits for its findings (the true scanner category; the generic
# ``static_analysis`` is retired). A tool is decided either by an explicit ``OBSERVATION_PRODUCERS`` row or, when its
# category classifies into a lead family, by the class: this table is what the guard proves exhaustive.
ADAPTER_CATEGORIES = {
    "tool-gitleaks": "secret_detection", "tool-semgrep": "source_sast", "tool-opengrep": "source_sast",
    "tool-gosec": "source_sast", "tool-mobsfscan": "source_sast", "tool-cppcheck": "source_sast",
    "tool-pmd": "source_sast", "tool-phpstan": "source_sast", "tool-phpcs": "source_sast",
    "tool-spotbugs": "source_sast", "tool-shellcheck": "shell_lint", "tool-psalm": "source_sast",
    "tool-syft": "software_inventory", "tool-osv-scanner": "vulnerability_matching",
    "tool-grype": "vulnerability_matching", "tool-hadolint": "config_lint", "tool-checkov": "configuration",
    "tool-trivy": "configuration", "tool-zizmor": "ci_security", "tool-blint": "binary_hardening",
}


def test_every_evidence_collection_tool_declares_a_category_and_has_a_decision() -> None:
    assert set(ADAPTER_CATEGORIES) == _evidence_tools(),         "a new or removed evidence-collection tool needs its parser category declared here"
    undecided = []
    for tool, category in sorted(ADAPTER_CATEGORIES.items()):
        assert category != "static_analysis", f"{tool} emits the retired generic category"
        if producer_decision("job_evidence_collection", tool) is not None:
            continue
        observation_class = classify({"tool_id": tool, "category": category})
        if CLASS_FAMILY.get(observation_class) is None and observation_class != "dependency":
            undecided.append((tool, category, observation_class))
    assert not undecided, f"tools with neither a decision row nor a category that maps to a family: {undecided}"


def test_category_decided_tools_need_no_scanner_id_row() -> None:
    """gitleaks, shellcheck, psalm and hadolint follow from their categories; the old scanner-id rows are gone."""
    for tool in ("tool-gitleaks", "tool-shellcheck", "tool-psalm", "tool-hadolint"):
        assert producer_decision("job_evidence_collection", tool) is None
    deliberate = {item.scanner for item in OBSERVATION_PRODUCERS if item.job == "job_evidence_collection"
                  and item.family is None}
    assert deliberate == {"tool-zizmor", "tool-syft", "tool-blint"}


def test_every_job_that_publishes_tool_observations_is_decided() -> None:
    """A new job deriving ``tool_observation`` entities must be mapped to a family or listed with a reason."""
    pattern = re.compile(r"derive\(\s*EntityKind\.TOOL_OBSERVATION")
    publishers = {path.parent.name for path in (ROOT / "src" / "appsec_review" / "jobs").glob("job_*/*.py")
                  if pattern.search(path.read_text(encoding="utf-8"))}
    decided = {item.job for item in OBSERVATION_PRODUCERS}
    assert publishers, "the producer scan found nothing; the pattern is stale"
    assert not publishers - decided, f"observation producers without a lead decision: {sorted(publishers - decided)}"


def test_decisions_are_well_formed_and_every_family_has_a_producer_selector() -> None:
    assert set(FAMILY_PRODUCERS) == set(FAMILIES) == set(FAMILY_RULES)
    assert all(name in PRODUCERS for names in FAMILY_PRODUCERS.values() for name in names)
    assert all(item.reason for item in OBSERVATION_PRODUCERS)
    keys = [(item.job, item.scanner) for item in OBSERVATION_PRODUCERS]
    assert len(keys) == len(set(keys)), "a producer has two decisions"
    assert set(CLASS_FAMILY.values()) <= set(FAMILIES)
    assert {item.family for item in OBSERVATION_PRODUCERS if item.family} <= set(FAMILIES)
    with pytest.raises(ValueError):
        lead_families.ProducerDecision("job_evidence_collection", "tool-x", "no_such_family", "reason")
    with pytest.raises(ValueError):
        lead_families.ProducerDecision("job_evidence_collection", "tool-x", None, "")


def test_deliberate_non_leads_are_listed_with_reasons() -> None:
    not_leads = {item.scanner for item in OBSERVATION_PRODUCERS if item.family is None}
    assert {"tool-syft", "tool-blint", "tool-zizmor"} <= not_leads
    assert set(NOT_A_LEAD_CLASSES) == {"diagnostic", "inventory", "binary"}


def _row(tool: str, **payload) -> dict:
    return {"identity": "asr:tool_observation:" + "0" * 64, "name": "rule", "payload": {"tool_id": tool, **payload}}


def _shard(job: str, tool: str | None = None) -> dict:
    return {"name": "observations", "shard_id": "s", "producer": {"job": job, **({"producer": tool} if tool else {})}}


@pytest.mark.parametrize(("tool", "category", "family"), [
    ("tool-gitleaks", "secret_detection", "secret"),
    ("tool-shellcheck", "shell_lint", "source_sast"),           # the generic ``static_analysis`` used to be dropped
    ("tool-psalm", "source_sast", "source_sast"),
    ("tool-semgrep", "source_sast", "source_sast"),
    ("tool-hadolint", "config_lint", "config_scanner"),
    ("tool-checkov", "configuration", "config_scanner"),
    ("tool-trivy", "configuration", "config_scanner"),
    ("tool-zizmor", "ci_security", None),
    ("tool-syft", "software_inventory", None),
    ("tool-blint", "binary_hardening", None),
    ("tool-pmd", "tool_diagnostic", None),
    ("tool-osv-scanner", "vulnerability_matching", "dependency_advisory"),
])
def test_evidence_collection_rows_map_to_their_decided_family(tool, category, family) -> None:
    row, shard = _row(tool, category=category), _shard("job_evidence_collection", tool)
    assert observation_family(row, shard) == family
    if family is None:
        assert non_lead_key(row, shard) is not None, "a deliberate non-lead is accounted, not silent"


def test_infer_rows_are_source_sast_leads_and_their_shard_counts_as_source_sast_coverage() -> None:
    row = {"identity": "asr:tool_observation:" + "1" * 64, "name": "NULL_DEREFERENCE",
           "payload": {"tool": "infer", "rule_id": "NULL_DEREFERENCE", "severity": "ERROR", "category": ""}}
    shard = {"name": "observations", "shard_id": "cpp-x-infer",
             "producer": {"job": "job_cpp_compiled_analysis", "branch": "infer"}}
    assert observation_family(row, shard) == "source_sast" and PRODUCERS["source_sast"](shard)
    assert not PRODUCERS["source_sast"]({**shard, "producer": {"job": "job_cpp_compiled_analysis", "branch": "ast"}})


def test_non_sast_evidence_tools_do_not_count_as_source_sast_coverage() -> None:
    for tool, producer in (("tool-gitleaks", "secret_scanner"), ("tool-hadolint", "config_scanner")):
        shard = _shard("job_evidence_collection", tool)
        assert PRODUCERS[producer](shard) and not PRODUCERS["source_sast"](shard)
    for tool in ("tool-syft", "tool-blint", "tool-zizmor"):
        assert not PRODUCERS["source_sast"](_shard("job_evidence_collection", tool))
    assert PRODUCERS["source_sast"](_shard("job_evidence_collection", "tool-semgrep"))


def test_an_unmapped_scanner_is_a_named_gap_never_a_silent_drop(secret_run, monkeypatch) -> None:
    decisions = tuple(item for item in OBSERVATION_PRODUCERS if item.scanner != "tool-gitleaks")
    monkeypatch.setattr(lead_families, "OBSERVATION_PRODUCERS", decisions)
    monkeypatch.setattr(lead_families, "CLASS_FAMILY", {"source_sast": "source_sast"})
    collection = collect_leads(accept_manifest(secret_run.run_root))
    assert not [item for item in collection.leads if item.family == "secret"]
    [gap] = [item for item in collection.gaps if item.producer == "unmapped_observations"]
    assert gap.state == "partial" and gap.scope == "observations/gitleaks:tool-gitleaks" and "1 observation" in gap.reason


def test_deliberate_non_leads_are_counted_in_the_manifest_not_in_gaps() -> None:
    row, shard = _row("tool-syft", category="software_inventory"), _shard("job_evidence_collection", "tool-syft")
    assert non_lead_key(row, shard) == "class:inventory"
    row = _row("tool-zizmor", category="ci_security")
    assert non_lead_key(row, _shard("job_evidence_collection", "tool-zizmor")) == "scanner:tool-zizmor"


# ------------------------------------------------------------------------------------------- secret redaction


def test_redaction_replaces_the_literal_and_keeps_the_line_structure() -> None:
    assert redact_source_line(f'static const char *kApiKey = "{FIXTURE_SECRET}";') == \
        f'static const char *kApiKey = "<redacted:{len(FIXTURE_SECRET)} chars>";'
    assert redact_source_line(f"  API_KEY={FIXTURE_SECRET}") == f"  API_KEY=<redacted:{len(FIXTURE_SECRET)} chars>"
    assert FIXTURE_SECRET not in redact_source_line(f"  token: {FIXTURE_SECRET}  # prod")
    assert FIXTURE_SECRET not in redact_source_line(f"send({FIXTURE_SECRET});")          # a bare, mixed-class token
    assert redact_source_line("int send_key() { return post(kApiKey); }") == "int send_key() { return post(kApiKey); }"
    assert redact_source_line("    AKIAIOSFODNN7EXAMPLE", whole_line=True) == "    <redacted:20 chars>"
    assert FIXTURE_SECRET not in (redact_message_for_request(f"found {FIXTURE_SECRET} here") or "")


def test_no_secret_value_reaches_any_artifact_the_intake_produces(secret_run, leaky_run, tmp_path) -> None:
    for fixture in (secret_run, leaky_run):
        scope = accept_manifest(fixture.run_root)
        collection = collect_leads(scope)
        assembly = assemble_packages(scope)
        out = tmp_path / fixture.run_root.parent.parent.name
        manifest = publish_packages(assembly, out)
        serialized = [repr(collection.leads), json.dumps(assembly.manifest, sort_keys=True),
                      manifest.read_text(encoding="utf-8")]
        serialized += [package.body.decode("utf-8") for package in assembly.packages]
        serialized += [path.read_text(encoding="utf-8") for path in sorted(out.rglob("*.json"))]
        core = RetrievalCore(fixture.runs_dir, fixture.run_id)
        for package in assembly.packages:
            view = build_view(package.document(), core, LIMITS)
            serialized.append(json.dumps(view.document, sort_keys=True))
            serialized += [json.dumps(list(rows), sort_keys=True) for rows in view.files.values()]
        text = "\n".join(serialized)
        assert "tool-gitleaks" in text                       # the artifacts were not simply empty
        assert FIXTURE_SECRET not in text and "sk_live_" not in text
        assert "kApiKey = " not in text.replace('kApiKey = \\"<redacted', "")


def test_the_model_facing_excerpt_redacts_the_literal_but_shows_where_it_is_used(secret_run) -> None:
    assembly = assemble_packages(accept_manifest(secret_run.run_root))
    package = _secret_package(assembly, secret_run)
    core = RetrievalCore(secret_run.runs_dir, secret_run.run_id)
    view = build_view(package, core, LIMITS)
    [span] = [item for item in view.document["source"] if item["role"] == "function"]
    lines = "\n".join(span["text"])
    assert FIXTURE_SECRET not in lines and f"<redacted:{len(FIXTURE_SECRET)} chars>" in lines
    assert "2| static const char *kApiKey = " in lines and "post(kApiKey)" in lines
    assert view.document["leads"][0]["family"] == "secret"
    assert FIXTURE_SECRET not in json.dumps(view.document)


def test_a_multi_line_secret_span_is_redacted_line_by_line() -> None:
    from appsec_review.review.package_view import _Builder
    builder = _Builder({}, None, LIMITS)
    builder.secret_lines["k.pem"] = [(2, 4)]
    lines = ["key = (", "-----BEGIN PRIVATE KEY-----", "MIIEvQIBADANBgkqhkiG9w0B", "-----END PRIVATE KEY-----", ")"]
    span = builder._span("ref", "k.pem", "sha", lines, 1, 5, "function", False)
    assert span["text"][0] == "1| key = (" and span["text"][4] == "5| )"
    assert all("<redacted:" in line for line in span["text"][1:4])
    assert "MIIEvQ" not in "\n".join(span["text"]) and "BEGIN PRIVATE" not in "\n".join(span["text"])


# ------------------------------------------------------------------------------------------ repeated patterns

EXPIRED = "fixture/expired-temporary"
UNCHECKED = "fixture/unchecked-result"
REPEATED_SITES = 36


@pytest.fixture(scope="module")
def repeated_run(tmp_path_factory):
    """CodeQL results: 36 sites of one shape, one more with a data flow, two other shapes and a small rule."""
    fixture = build_accepted_index_set(tmp_path_factory.mktemp("lead-coverage-repeated"),
                                       omit=("scanner_correlation",))
    pointer = json.loads((fixture.run_root / "data/indices/accepted.json").read_text(encoding="utf-8"))
    manifest = json.loads((fixture.run_root / pointer["manifest_path"]).read_text(encoding="utf-8"))
    identities = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}) for raw in manifest["indexes"]]
    database = fixture.run_root / "data/indices/observations/repeated.sqlite"
    builder = IndexBuilder(database, name="observations", fingerprint="9" * 64, target_snapshot=SNAPSHOT,
                           shard_id="repeated")
    ids: dict[str, list[str]] = {"repeated": [], "flow": [], "released": [], "plain": [], "small": []}

    def report(group: str, rule: str, path: str, statements: list[str]) -> None:
        name = f"item{sum(len(found) for found in ids.values())}"
        file = fixture.target / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("\n".join(["void Update() {", *(line.format(name) for line in statements), "}", ""]),
                        encoding="utf-8", newline="\n")
        identity = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"repeated": name})
        line = 1 + len(statements)
        message = f"{name} is dereferenced here but the temporary object went out of scope [here](1)."
        extra = {"code_flows": [{"steps": [{"path": path, "line": 2}, {"path": path, "line": line}]}]} \
            if group == "flow" else {}
        builder.add_entity(EntityRecord(identity, rule, rule, message, {
            "record_kind": "finding", "scanner": "codeql", "tool_id": "codeql", "observation_class": "codeql",
            "category": "sast", "rule_id": rule, "native_rule_id": rule, "severity": "high", "native_severity": "8.8",
            "message": message, "gaps": [], **extra,
        }, SourceLocation(SNAPSHOT, path, file_sha256(file), 0, file.stat().st_size, line, line, 1, 1,
                          {"fixture": path}, "fixture-exact", 1.0)))
        ids[group].append(identity.value)

    accessor = ['  Item* {0} = store.Find("a").Get();', "  int count = 1;", "  {0}->Draw(count);"]
    for number in range(REPEATED_SITES):
        report("repeated", EXPIRED, f"native/src/area{number % 4}/site{number:02}.cpp", accessor)
    report("flow", EXPIRED, "native/src/area0/flow.cpp", accessor)
    report("released", EXPIRED, "native/src/area0/released.cpp",
           [accessor[0], "  store.Release();", accessor[2]])
    report("plain", EXPIRED, "native/src/area1/plain.cpp", ["  Item* {0} = MakeItem();", accessor[2]])
    for number in range(4):
        report("small", UNCHECKED, f"native/src/area2/small{number}.cpp", accessor)
    builder.add_coverage("repeated", "complete")
    identities.append(IndexIdentity(
        "observations", "appsec-review/retrieval-index/2", builder.build(), "9" * 64,
        database.relative_to(fixture.run_root).as_posix(), {"job": "job_codeql_analysis"}, (), "repeated"))
    path = fixture.run_root / "data/indices/manifests/repeated-manifest.json"
    write_manifest(path, run_id=fixture.run_id, target_snapshot=SNAPSHOT, target_root=fixture.target,
                   indexes=identities, upstream_manifests=manifest.get("upstream_manifests", ()))
    scope = accept_manifest(fixture.run_root, manifest_path=path, manifest_sha256=file_sha256(path))
    return scope, collect_leads(scope), ids


def test_a_repeated_pattern_enters_lane_a_through_representatives_and_lists_every_site(repeated_run) -> None:
    scope, collection, ids = repeated_run
    [pattern] = collection.repeated_patterns
    assembly = assemble_packages(scope, collection=collection)
    lane_a = {lead_id for package in assembly.packages if package.kind == "finding_lead" for lead_id in package.lead_ids}
    further = REPEATED_SITES - len(pattern.representatives)

    assert sorted((*pattern.representatives, *pattern.members)) == sorted(ids["repeated"])
    assert lane_a & set(ids["repeated"]) == set(pattern.representatives)
    leads = {lead.observation_id: lead for lead in collection.leads}
    assert len({Path(leads[lead_id].path).parent for lead_id in pattern.representatives}) == 3
    # A data flow, another shape of the same rule and a small group each stay leads of their own.
    assert {*ids["flow"], *ids["released"], *ids["plain"], *ids["small"]} <= lane_a

    document = excluded_leads_document(collection, assembly, run_id=scope.run_id,
                                       manifest_sha256=scope.manifest_sha256, policy={})
    rows = {row["lead_id"]: row for row in document["leads"] if row["residual_coverage"] == "repeated_pattern"}
    assert set(rows) == set(pattern.members)
    for lead_id, row in rows.items():
        assert (row["path"], row["start_line"]) == (leads[lead_id].path, leads[lead_id].start_line)
        assert row["repeated_pattern"] == pattern.group_id and row["canonical_lead_id"] in pattern.representatives
    [group] = document["repeated_patterns"]
    assert group["statement"] == f"{further} further sites of the same pattern, not individually reviewed"
    assert [gap["reason"].startswith(group["statement"]) for gap in assembly.manifest["gaps"]
            if gap["producer"] == "repeated_patterns"] == [True]
    schema = json.loads((ROOT / "docs/schemas/review-package-manifest.schema.json").read_text(encoding="utf-8"))
    assert not list(jsonschema.Draft202012Validator(schema).iter_errors(assembly.manifest))

    claim = "claim-" + "a" * 64
    package = next(package.package_id for package in assembly.packages
                   if package.kind == "finding_lead" and pattern.representatives[0] in package.lead_ids)
    accounting = build_sast_alert_accounting(
        manifest=assembly.manifest, collection=collection, excluded_leads_doc=document,
        lead_packages_doc=assembly.manifest,
        lane_doc={"lead_accounting": {package: {pattern.representatives[0]: "proposal"}},
                  "proposals": {claim: [package]}},
        projection_doc={"claims": {claim: {"claim_id": claim, "state": "confirmed", "lane": "lead"}}})
    alerts = {row["observation_id"]: row for row in accounting["alerts"]}
    assert {alerts[lead_id]["disposition"] for lead_id in pattern.members} == {"incomplete:repeated_pattern"}
    assert accounting["repeated_patterns"][0]["same_pattern_claim_ids"] == [claim]


def test_an_accepted_risk_leaves_before_a_repeated_pattern_is_grouped(repeated_run) -> None:
    scope, collection, ids = repeated_run
    exceptions = parse_risk_exceptions({"entries": [{
        "id": "EX-1", "product": "example-product", "reason": "Accepted.", "approved_by": "Example Owner",
        "recorded_on": "2026-01-05", "expires_on": "2026-06-30", "rules": [EXPIRED], "paths": ["native/src/area0/**"]}]})
    filtered = collect_leads(scope, exceptions=ExceptionPolicy(exceptions, "2026-02-01", "test"))
    leads = {lead.observation_id: lead for lead in collection.leads}
    accepted = {lead_id for lead_id in (*ids["repeated"], *ids["flow"], *ids["released"])
                if leads[lead_id].path.startswith("native/src/area0/")}
    [before], [pattern] = collection.repeated_patterns, filtered.repeated_patterns

    # Without the list an accepted site represents the group, so grouping first would have kept it.
    assert accepted & set(before.representatives)
    assert sorted((*pattern.representatives, *pattern.members)) == sorted(set(ids["repeated"]) - accepted)
    assert {item.lead.observation_id for item in filtered.excluded if item.reason == "accepted_risk"} == accepted
    assembly = assemble_packages(scope, collection=filtered)
    [group] = excluded_leads_document(filtered, assembly, run_id=scope.run_id,
                                      manifest_sha256=scope.manifest_sha256, policy={})["repeated_patterns"]
    assert group["statement"].startswith(f"{REPEATED_SITES * 3 // 4 - len(pattern.representatives)} further sites")
    # Each accepted site stays accounted for, by itself.
    rows = {row["observation_id"]: row for row in build_sast_alert_accounting(
        manifest=assembly.manifest, collection=filtered, lead_packages_doc=assembly.manifest,
        excluded_leads_doc=excluded_leads_document(filtered, assembly, run_id=scope.run_id,
                                                   manifest_sha256=scope.manifest_sha256, policy={}),
        lane_doc={"lead_accounting": {}, "proposals": {}}, projection_doc={"claims": {}})["alerts"]}
    assert all(rows[lead_id]["canonical_observation_id"] is None for lead_id in accepted & set(rows))
    schema = json.loads((ROOT / "docs/schemas/review-package-manifest.schema.json").read_text(encoding="utf-8"))
    assert not list(jsonschema.Draft202012Validator(schema).iter_errors(assembly.manifest))


def test_the_first_check_covers_the_representatives_and_not_the_members(repeated_run) -> None:
    scope, collection, _ = repeated_run
    [pattern] = collection.repeated_patterns
    checked = {lead.observation_id for lead in reviewable_leads(collection)}
    assert set(pattern.representatives) <= checked and not set(pattern.members) & checked

    chosen = pattern.representatives[0]
    after = collect_leads(scope, first_check={chosen: "looks_real"})
    assert after.repeated_patterns == collection.repeated_patterns
    states = {lead.observation_id: lead.first_check for lead in after.leads}
    assert states[chosen] == "looks_real" and states[pattern.representatives[1]] == "unchecked"
    assert {states[member] for member in pattern.members} == {None}


def test_further_sites_share_the_answer_when_the_first_check_sets_every_representative_aside(repeated_run) -> None:
    scope, collection, _ = repeated_run
    [pattern] = collection.repeated_patterns
    states = {lead.observation_id: "admitted_without_check" for lead in reviewable_leads(collection)}
    checked = collect_leads(scope, first_check={**states, **dict.fromkeys(pattern.representatives, "does_not_look_real")})

    assembly = assemble_packages(scope, collection=checked)

    entries = {entry["lead_id"]: entry for entry in assembly.manifest["admission"]}
    sites = [entries[lead_id] for lead_id in (*pattern.representatives, *pattern.members)]
    assert {(entry["status"], entry["residual_coverage"], *entry["reasons"]) for entry in sites} == {
        ("not_admitted", "first_check_does_not_look_real")}
    assert {entries[member]["canonical_lead_id"] for member in pattern.members} <= set(pattern.representatives)
    [gap] = [gap for gap in assembly.manifest["gaps"] if gap["producer"] == "repeated_patterns"]
    assert f"its {len(pattern.members)} other site(s) were not checked themselves" in gap["reason"]
    document = excluded_leads_document(checked, assembly, run_id=scope.run_id,
                                       manifest_sha256=scope.manifest_sha256, policy={})
    rows = {row["lead_id"]: row for row in document["leads"]}
    assert {rows[member]["first_check"] for member in pattern.members} == {None}
    alerts = {row["observation_id"]: row["disposition"] for row in build_sast_alert_accounting(
        manifest=assembly.manifest, collection=checked, excluded_leads_doc=document,
        lead_packages_doc=assembly.manifest, lane_doc={"lead_accounting": {}, "proposals": {}},
        projection_doc={"claims": {}})["alerts"]}
    assert {alerts[entry["lead_id"]] for entry in sites} == {"incomplete:first_check_does_not_look_real"}


@pytest.mark.parametrize("state", ["not_scored", "no_route_found", "missing_fact", "file_not_built", "file_not_parsed"])
def test_what_reaches_a_representative_says_nothing_about_the_further_sites(repeated_run, state) -> None:
    scope, collection, _ = repeated_run
    [pattern] = collection.repeated_patterns
    states = {lead.observation_id: "admitted_without_check" for lead in reviewable_leads(collection)}
    checked = collect_leads(scope, first_check={**states, **dict.fromkeys(pattern.representatives, state)})

    assembly = assemble_packages(scope, collection=checked)

    entries = {entry["lead_id"]: entry for entry in assembly.manifest["admission"]}
    assert {entries[lead_id]["residual_coverage"] for lead_id in pattern.representatives} == {f"first_check_{state}"}
    assert {(entries[lead_id]["status"], entries[lead_id]["residual_coverage"]) for lead_id in pattern.members} == {
        ("not_admitted", "repeated_pattern")}
    assert {entries[lead_id]["canonical_lead_id"] for lead_id in pattern.members} <= set(pattern.representatives)


def test_further_sites_only_fill_the_room_left_on_a_hunt_menu(repeated_run) -> None:
    scope, collection, _ = repeated_run
    [pattern] = collection.repeated_patterns

    def hunt(max_package_bytes: int) -> tuple[Any, set[str]]:
        settings = PackageSettings(max_package_bytes=max_package_bytes)
        for package in assemble_packages(scope, settings, collection=collection).packages:
            if package.kind == "hunt":
                listed = {lead["observation_id"] for lead in package.unit_context.document.get("scanner_leads", ())}
                if set(pattern.members) <= listed:
                    return package, listed
        raise AssertionError("no hunt package belongs to the pattern's unit")

    whole, listed = hunt(256 * 1024)
    assert set(whole.lead_ids) == listed
    small, listed = hunt(len(whole.body) - 4_000)
    omitted = set(whole.lead_ids) - set(small.lead_ids)
    assert omitted and omitted < set(pattern.members) and omitted <= listed
    assert small.document()["truncation"]["omitted_leads"] == len(omitted)


def test_repeated_pattern_groups_need_a_clear_size_and_ignore_input_order(repeated_run) -> None:
    _, collection, ids = repeated_run
    leads = [lead for lead in collection.leads if lead.observation_id in ids["repeated"]]
    names = {lead.observation_id: str(lead.message).split()[0] for lead in leads}

    def lines(lead) -> list[str]:
        name = names[lead.observation_id]
        return ["void Update() {", f'  Item* {name} = store.Find("a").Get();', "  int count = 1;",
                f"  {name}->Draw(count);"]

    assert group_repeated_patterns(leads[:MIN_GROUP_SIZE - 1], lines) == ()
    assert group_repeated_patterns(leads, lambda lead: None) == ()
    assert group_repeated_patterns(reversed(leads), lines) == group_repeated_patterns(leads, lines) \
        == collection.repeated_patterns
    # The rule text and the engine do not matter: another scanner's leads group the same way, on their own.
    other = [replace(lead, scanner="semgrep", family="source_sast", observation_id=f"{lead.observation_id}-other")
             for lead in leads]
    names.update({lead.observation_id: str(lead.message).split()[0] for lead in other})
    assert [pattern.scanner for pattern in group_repeated_patterns([*leads, *other], lines)] == ["codeql", "semgrep"]


# -- CodeQL names its weaknesses only in the rule's tags ----------------------------------------------------------

@pytest.fixture(scope="module")
def tagged_run(tmp_path_factory):
    """CodeQL results as the normalizer stores them: the rule object with its tags and no CWE field."""
    fixture = build_accepted_index_set(tmp_path_factory.mktemp("lead-coverage-tags"), omit=("scanner_correlation",))
    pointer = json.loads((fixture.run_root / "data/indices/accepted.json").read_text(encoding="utf-8"))
    manifest = json.loads((fixture.run_root / pointer["manifest_path"]).read_text(encoding="utf-8"))
    identities = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}) for raw in manifest["indexes"]]
    database = fixture.run_root / "data/indices/observations/tagged.sqlite"
    builder = IndexBuilder(database, name="observations", fingerprint="8" * 64, target_snapshot=SNAPSHOT,
                           shard_id="tagged")
    path = "native/src/tagged.cpp"
    file = fixture.target / path
    file.write_text("\n".join(["void Update() {", *["  Step();"] * 9, "}", ""]), encoding="utf-8", newline="\n")
    ids = {}
    for key, line, rule, tags in (
            ("overflow", 4, "cpp/integer-multiplication-cast-to-long", ["security", "external/cwe/cwe-190"]),
            ("freed", 4, "cpp/cert/do-not-access-freed-memory",
             ["external/cert/id/mem50-cpp", "external/cert/severity/high", "external/cert/obligation/rule"]),
            ("both", 9, "cpp/both", ["external/cwe/cwe-457", "external/cert/id/mem50-cpp"]),
            ("no-guideline", 10, "cpp/cert/range-check-string-element-access",
             ["external/cert/id/str53-cpp", "external/cert/severity/low"])):
        identity = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"tagged": key})
        ids[key] = identity.value
        builder.add_entity(EntityRecord(identity, rule, rule, key, {
            "record_kind": "finding", "scanner": "codeql", "tool_id": "codeql", "observation_class": "codeql",
            "category": "sast", "rule_id": rule, "native_rule_id": rule, "severity": "high", "native_severity": "8.8",
            "message": key, "gaps": [], "rule": {"id": rule, "properties": {"tags": tags}}, "properties": {},
        }, SourceLocation(SNAPSHOT, path, file_sha256(file), 0, file.stat().st_size, line, line, 1, 1,
                          {"fixture": path}, "fixture-exact", 1.0)))
    builder.add_coverage("tagged", "complete")
    identities.append(IndexIdentity(
        "observations", "appsec-review/retrieval-index/2", builder.build(), "8" * 64,
        database.relative_to(fixture.run_root).as_posix(), {"job": "job_codeql_analysis"}, (), "tagged"))
    published = fixture.run_root / "data/indices/manifests/tagged-manifest.json"
    write_manifest(published, run_id=fixture.run_id, target_snapshot=SNAPSHOT, target_root=fixture.target,
                   indexes=identities, upstream_manifests=manifest.get("upstream_manifests", ()))
    scope = accept_manifest(fixture.run_root, manifest_path=published, manifest_sha256=file_sha256(published))
    return scope, collect_leads(scope), ids


def test_a_codeql_lead_takes_its_cwe_from_the_rule_tags_or_from_its_cert_rule(tagged_run) -> None:
    _scope, collection, ids = tagged_run
    leads = {lead.observation_id: lead for lead in collection.leads}
    found = {key: (leads[identity].rule_cwe, leads[identity].mapped_cwe) for key, identity in ids.items()}
    assert found == {
        "overflow": (("CWE-190",), ()),
        # The CERT page of MEM50-CPP lists both; the CWE is marked as mapped because the scanner did not state it.
        "freed": (("CWE-415", "CWE-416"), ("CWE-415", "CWE-416")),
        "both": (("CWE-457",), ()),
        "no-guideline": ((), ()),
    }
    assert collection.cert_rules_without_cwe == {"cert-cpp:str53-cpp": 1}


def test_the_cert_severity_tag_is_its_own_field_and_changes_no_severity(tagged_run, monkeypatch) -> None:
    scope, collection, ids = tagged_run
    leads = {lead.observation_id: lead for lead in collection.leads}
    assert {key: leads[identity].rule_author_severity_tag for key, identity in ids.items()} == {
        "overflow": None, "freed": "high", "both": None, "no-guideline": "low"}
    # The fixture reports no severity these leads can be ranked by, and the tag does not fill it in.
    assert {leads[identity].reported_severity for identity in ids.values()} == {"unknown"}

    monkeypatch.setattr(lead_families, "cert_severity_tag", lambda _payload: None)
    untagged = collect_leads(scope).leads
    assert [replace(lead, rule_author_severity_tag=None) for lead in collection.leads] == list(untagged)
    assert [(lead.effective_severity, lead_priority_key(lead)) for lead in collection.leads] == [
        (lead.effective_severity, lead_priority_key(lead)) for lead in untagged]


def test_codeql_leads_with_different_weaknesses_on_one_line_are_not_grouped(tagged_run) -> None:
    """Both rule ids say nothing about the weakness class, so without a CWE the two leads were one defect."""
    _scope, collection, ids = tagged_run
    leads = {lead.observation_id: lead for lead in collection.leads}
    site = [leads[ids["overflow"]], leads[ids["freed"]]]
    grouped = cluster_leads(site, lambda _path, _line: set(), 8)
    assert sorted(len(group) for group in grouped) == [1, 1]


def test_a_package_says_which_weaknesses_came_from_the_cert_rule(tagged_run) -> None:
    scope, collection, ids = tagged_run
    assembly = assemble_packages(scope, PackageSettings(), collection=collection)
    menu = {lead["observation_id"]: lead for package in assembly.packages if package.kind == "finding_lead"
            for lead in json.loads(package.body)["lead_menu"]}
    origins = {key: {block["cwe_id"]: block["origin"] for block in menu[ids[key]]["weaknesses"]} for key in ids}
    assert origins == {"overflow": {"CWE-190": "rule"}, "freed": {"CWE-415": "cert_rule", "CWE-416": "cert_rule"},
                       "both": {"CWE-457": "rule"}, "no-guideline": {}}
    assert menu[ids["overflow"]]["rule_cwe"] == ["CWE-190"]
    assert assembly.manifest["counts"]["cert_rules_without_cwe"] == {"cert-cpp:str53-cpp": 1}


def test_the_cert_map_repeats_the_reviewed_sei_mapping_and_refuses_changed_bytes(tmp_path, monkeypatch) -> None:
    from appsec_review.review import cert_weaknesses
    from appsec_review.review.models import IntegrityError
    pack = json.loads((ROOT / "rules/sei-cert/mappings/cpp.json").read_text(encoding="utf-8"))
    official = {f"cert-cpp:{rule['id'].lower()}": tuple(rule["cwe"]) for rule in pack["rules"] if rule["cwe"]}
    del official["cert-cpp:ctr53-cpp"]          # CWE-119 is a label of that page, not a related guideline
    assert dict(cert_weaknesses.cert_cwe_map()) == official

    changed = tmp_path / "cert-cwe.json"
    changed.write_bytes(cert_weaknesses.CERT_CWE_PATH.read_bytes().replace(b"CWE-416", b"CWE-787"))
    monkeypatch.setattr(cert_weaknesses, "CERT_CWE_PATH", changed)
    with pytest.raises(IntegrityError, match="pinned SHA-256"):
        cert_weaknesses.cert_cwe_map.__wrapped__()
