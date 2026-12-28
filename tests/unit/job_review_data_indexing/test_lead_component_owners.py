"""Scanner leads are filed under the component that security tagging decided for their file."""
from __future__ import annotations

import hashlib
from types import SimpleNamespace

import pytest

from appsec_review.indexing.component_owners import accepted_component_owners
from appsec_review.indexing.products_base import AcceptedShards
from appsec_review.indexing.sast import build_scanner_correlation
from appsec_review.jobs.job_inference_security_review.file_owners import with_file_owners
from appsec_review.review.scope import accept_manifest
from appsec_review.review_packages import _build_document_subject_resolver, _lead
from tests.fixtures.inference_review.builder import build_accepted_index_set
from tests.unit.review.test_component_file_owners import NATIVE, PARSE, SVC, saved

# The older folder-root answer of the prioritization syntax facts.
SYNTAX = {"files": {PARSE: {"component_id": "component:0099", "suppressions": []}}}


@pytest.fixture
def run(tmp_path):
    fixture = build_accepted_index_set(tmp_path, facets=True, publish_v1_packages=False)
    scope = accept_manifest(fixture.run_root)
    documents = (fixture.run_root / "jobs/job_security_tagging/default/current/out/tagging_documents").resolve()
    documents.parent.chmod(0o755)
    documents.mkdir(exist_ok=True)
    documents.chmod(0o755)
    view = AcceptedShards(fixture.run_root, scope.shards, scope.target_snapshot)
    return SimpleNamespace(scope=scope, documents=documents, view=view)


def correlate(view, syntax=SYNTAX):
    owners = accepted_component_owners(view)
    product = build_scanner_correlation(view, syntax, [], {"menu_partition_size": 50}, component_owners=owners.lookup)
    return owners, product, [fact.result for fact in product.facts if fact.fact_type == "lead"]


def test_shared_file_lead_keeps_all_owners_and_the_primary_of_the_inference_review(run):
    documents = saved(run.documents, run.scope, {PARSE: (NATIVE, SVC)})
    owners, product, leads = correlate(run.view)
    lead = next(item for item in leads if item["location"].get("source_path") == PARSE)

    chosen = [item.component_id for item in with_file_owners(run.scope, documents).components_for(PARSE)]
    assert lead["component_ids"] == chosen == [SVC, NATIVE]
    assert (lead["component_id"], lead["component_basis"]) == (SVC, "security_tagging")
    assert (_lead(lead)["component_id"], _lead(lead)["component_ids"]) == (SVC, chosen)
    menus = {fact.result["component_id"]: fact.result["members"] for fact in product.facts
             if fact.fact_type == "menu" and fact.result["menu"] == "high_critical"}
    assert lead["observation_id"] in {item["observation_id"] for item in menus[SVC]}

    # The owner decision is part of the reuse identity: another list may not restore this product.
    saved(run.documents, run.scope, {PARSE: (NATIVE,)})
    again, _, _ = correlate(run.view)
    assert again.identity != owners.identity


def test_unusable_source_lists_keep_the_older_component_and_say_why(run):
    saved(run.documents, run.scope, {PARSE: (SVC,)}, target_snapshot="0" * 64)
    owners, _, leads = correlate(run.view)
    lead = next(item for item in leads if item["location"].get("source_path") == PARSE)
    assert owners.lookup is None and "different target snapshot" in owners.problem
    assert (lead["component_id"], lead["component_basis"]) == ("component:0099", "producer")


def test_first_party_leads_without_an_owner_are_counted_in_one_gap(run):
    product = build_scanner_correlation(run.view, {"files": {}}, [], {"menu_partition_size": 50},
                                        component_owners=lambda path: ((), "folder"))
    leads = [fact.result for fact in product.facts if fact.fact_type == "lead"]
    unowned = [item for item in leads if item["component_id"] == "unassigned"]
    located = [item for item in unowned if item["source_disposition"] == "first_party"]
    severe = sum(item["normalized_reported_severity"] in {"critical", "high"} for item in located)
    assert severe
    assert [gap for gap in product.gaps if gap.startswith("unassigned component")] == [
        f"unassigned component: {len(located)} first-party scanner lead(s), {severe} of them high or critical, "
        "have no component owner"]
    # A lead without a source path is not called first-party: it has a count and a gap of its own.
    unlocated = [item for item in unowned if item not in located]
    assert unlocated and {item["source_disposition"] for item in unlocated} == {"undecided"}
    assert product.counts["undecided_lead_facts"] == len(unlocated)
    assert [gap for gap in product.gaps if gap.startswith(f"origin undecided: {len(unlocated)} ")]


def test_document_route_goes_to_the_tagging_owner_of_its_handler(run, tmp_path):
    saved(run.documents, run.scope, {"native/app.py": (SVC,)})
    content = b'@app.get("/health")\ndef health():\n    return {"ok": True}\n'
    target = (tmp_path / "routes").resolve()
    (target / "native").mkdir(parents=True)
    (target / "native/app.py").write_bytes(content)
    source = SimpleNamespace(identity="source:app", payload={"language": "python"}, location={
        "path": "native/app.py", "file_sha256": hashlib.sha256(content).hexdigest(), "line": 1, "end_line": 3})
    view = SimpleNamespace(select=lambda name, **_: [{"index": name}],
                           entities=lambda shards, kinds=(): [source] if "source_file" in kinds else [])
    older = {"native/app.py": [SimpleNamespace(payload={"component_id": "component:0099"}, identity="p")]}
    resolve = _build_document_subject_resolver(SimpleNamespace(target_root=target), view, older,
                                               accepted_component_owners(run.view).lookup)
    component, sources, gap = resolve(SimpleNamespace(identity="d"), {"subject_type": "route", "key": "GET /health"})
    assert (component, [item.identity for item in sources], gap) == (SVC, ["source:app"], None)
