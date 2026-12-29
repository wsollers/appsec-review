"""Tagging and the OWASP assessment agree on ownership: a generated project's component gets its controls."""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import tomllib

from appsec_review.config.collation import CollationSettings
from appsec_review.jobs.job_security_tagging.collation import collect_facets
from appsec_review.jobs.job_security_tagging.taxonomy import assignment
from appsec_review.owasp_workbench import (
    build_applicability, classify_components, evidence, load_catalogs, partition_work, select_profiles,
)
from appsec_review.review.scope import Component
from tests.unit.job_security_tagging.helpers import msbuild, product, taxonomy

ROOT = Path(__file__).resolve().parents[3]
LISTEN = """#include <winsock2.h>
#include <string.h>

int serve(SOCKET s) {
  char buffer[64];
  char name[8];
  listen(s, 4);
  SOCKET c = accept(s, 0, 0);
  int n = recv(c, buffer, sizeof buffer, 0);
  strcpy(name, buffer);
  return n;
}
"""


def test_generated_project_is_a_network_service_with_dispatched_asvs_controls(accepted, settings, monkeypatch):
    listing = msbuild(r"..\..\net\listen.cpp")
    files = {"game/gen/vs/client.vcxproj": listing, "game/gen/vs/server.vcxproj": listing, "game/net/listen.cpp": LISTEN}
    manifests = {"client": "game/gen/vs/client.vcxproj", "server": "game/gen/vs/server.vcxproj"}
    indexes, scope, gaps = product(files, manifests)
    assert gaps == []
    vocabulary, rules, _ = taxonomy()
    [finding] = scope.subjects("tool_observation", "finding", "game/net/listen.cpp")
    observed = assignment(vocabulary=vocabulary, tag="cwe:121", basis="reported", subject=finding,
                          producer={"name": "scanner"}, evidence=[{"ref": "finding"}])
    records, _, _ = collect_facets(indexes, scope, vocabulary, rules, CollationSettings(), [observed], 1000)

    rows = [{"identity": f"component-{name}", "kind": "component", "index": "components", "shard_id": "default",
             "location": None, "payload": {
                 "component_id": name, "root": "game/gen/vs", "manifest": path,
                 "manifest_sha256": sha256(files[path].encode()).hexdigest()}} for name, path in manifests.items()]
    rows += [{"identity": record["assignment_id"], "kind": "tag_assignment", "index": "tags", "shard_id": "default",
              "name": record["tag"], "location": None, "payload": record}
             for record in [observed, *records]]
    boundary = accepted(files, languages={"game/net/listen.cpp": "C++"}, extra_rows=rows, extra_shards=({
        "name": "tags", "shard_id": "default", "sha256": "5" * 64, "producer": {"job": "job_security_tagging"}},))
    boundary.scope.components = tuple(Component(name, "game/gen/vs", f"component-{name}") for name in manifests)
    monkeypatch.setattr(evidence, "accept_manifest", lambda *args, **kwargs: boundary.scope)
    monkeypatch.setattr(evidence, "EvidenceResolver", lambda *args, **kwargs: boundary.resolver)
    inputs = evidence.accepted_inputs(boundary.resolver.core, settings, manifest_path=boundary.scope.manifest_path)

    for component in inputs["components"]:
        assert "cwe:121" in {item["tag"] for item in component["routing_context"]}
    document = tomllib.loads((ROOT / "appsec-review.toml").read_text(encoding="utf-8"))
    catalogs = load_catalogs(ROOT, document["jobs"]["job_owasp_control_assessment"]["settings"]["standards"])
    classifications = classify_components(inputs["components"], assessment_mode="assessment")
    for item in classifications:
        assert "target:network-service" in item["target_classes"]
    matrix = build_applicability(catalogs, classifications, select_profiles(
        catalogs, asvs_level=2, masvs_profile="L2"))
    asvs = [row for row in matrix if row["standard"] == "ASVS"]
    assert not any(row["outcome"] == "cannot_determine" for row in asvs)
    work = partition_work(matrix, ROOT)
    dispatched = {(row["component_id"], row["control_id"]) for row in asvs if row["outcome"] in {"applicable", "conditional"}}
    assert {component for component, _ in dispatched} == {"client", "server"}
    assert work["accounting"]["dispatched_rows"] >= 2
