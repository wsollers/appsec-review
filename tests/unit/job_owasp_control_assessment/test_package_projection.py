import pytest
from dataclasses import replace

from appsec_review.owasp_workbench.evidence import component_evidence
from appsec_review.owasp_workbench.engine import build_finding_packages
from appsec_review.owasp_workbench.obligations import PROCEDURES


def package(accepted, maximum):
    fixture = accepted({"api.py": "def query(value):\n    return db.execute('SELECT x FROM t WHERE id = ' + value)\n"})
    ref = fixture.resolver.materialize(fixture.files[0].identity, component_id="api")
    evidence = [{"component_id": "api", "category": "declaration", "evidence_id": str(number)}
                for number in range(100)] + [{"component_id": "api", **ref}]
    rule = next(item for item in PROCEDURES if item.control == "V1.2.4")
    control_id = "ASVS:5.0.0:V1.2.4"
    row = {"row_id": "r", "target_id": fixture.scope.target_snapshot, "project_id": "project",
           "component_id": "api", "standard": "ASVS", "version": "5.0.0", "profile": "L2",
           "control_identity": control_id, "control_id": "V1.2.4", "evidence_mode": "static_source",
           "required_tools": []}
    control = {"control_identity": control_id, "family": "ASVS", "id": "V1.2.4", "version": "5.0.0",
               "title": "SQL", "text": rule.control_text}
    result, = build_finding_packages(
        {"batch_id": "batch", "row_ids": ["r"], "required_tools": []}, [row], [control],
        [{"component_id": "api", "roles": ["application_api_server"], "evidence": []}], evidence,
        retrieval_manifest={}, assessment_mode="assessment", max_evidence=maximum)
    return result


def test_configured_evidence_beyond_the_old_100_record_limit_reaches_worker(accepted):
    result = package(accepted, 101)
    cited = {eid for obligation in result["proof_obligations"] for eid in obligation["evidence_ids"]}
    assert {ref["evidence_id"] for ref in result["evidence_references"]} == cited
    assert len(result["evidence_references"]) == 1
    assert any(item["supported"] for item in result["proof_obligations"])
    assert result["evidence_references"][-1]["source_subject"]["complete"]


def test_omitted_evidence_cannot_generate_an_unanswerable_obligation(accepted):
    result = package(accepted, 100)
    assert result["evidence_references"] == []
    assert not any(item["supported"] for item in result["proof_obligations"])
    assert any("omitted 1" in gap for gap in result["limitations"])


@pytest.mark.parametrize("maximum", [0, 201, True])
def test_projection_bound_is_closed(accepted, maximum):
    with pytest.raises(ValueError, match="between 1 and 200"):
        package(accepted, maximum)


def test_unsupported_indexed_file_cannot_starve_supported_subjects(accepted, settings):
    # T-5013 reads C, so the unsupported indexed file is Go here.
    fixture = accepted({
        "a.go": "func service() {}\n",
        "z.py": "def query(value):\n    return db.execute('SELECT x FROM t WHERE id = ' + value)\n",
    }, hints=(("a.go", 1, 1),), languages={"a.go": "Go", "z.py": "Python"})
    evidence, gaps = component_evidence(
        fixture.resolver, "api", fixture.files, replace(settings, max_discovery_files=1))
    assert len(evidence) == 1
    assert evidence[0]["reference"]["locator"]["path"] == "z.py"
    assert any("max_discovery_files" in gap for gap in gaps)


def _c_package(accepted, settings, source, control_id, **bounds):
    fixture = accepted({"src/server.c": source}, languages={"src/server.c": "C"})
    evidence, _ = component_evidence(fixture.resolver, "api", fixture.files, settings)
    rule = next(item for item in PROCEDURES if item.control == control_id)
    identity = f"ASVS:5.0.0:{control_id}"
    row = {"row_id": "r", "target_id": fixture.scope.target_snapshot, "project_id": "project",
           "component_id": "api", "standard": "ASVS", "version": "5.0.0", "profile": "L2",
           "control_identity": identity, "control_id": control_id, "evidence_mode": "static_source",
           "required_tools": []}
    control = {"control_identity": identity, "family": "ASVS", "id": control_id, "version": "5.0.0",
               "title": "control", "text": rule.control_text}
    result, = build_finding_packages(
        {"batch_id": "batch", "row_ids": ["r"], "required_tools": []}, [row], [control],
        [{"component_id": "api", "roles": ["network_service"], "evidence": [],
          "source_support": {"languages": ["c-cpp"]}}], evidence,
        retrieval_manifest={}, assessment_mode="assessment", max_subjects=40, **bounds)
    return result


def test_the_byte_bound_never_separates_a_question_from_its_source(accepted, settings):
    source = "".join(f"int run_{index}(const char *line) {{\n  /* {'x' * 400} */\n  return system(line);\n}}\n"
                     for index in range(12))
    unbounded = _c_package(accepted, settings, source, "V1.2.5")
    bounded = _c_package(accepted, settings, source, "V1.2.5", max_evidence_bytes=1000)
    supported = [item for item in bounded["proof_obligations"] if item["supported"]]
    assert len(supported) == 12
    assert {identity for item in supported for identity in item["evidence_ids"]} == {
        item["evidence_id"] for item in bounded["evidence_references"]}
    assert bounded["evidence_references"] == unbounded["evidence_references"]
    assert not any("package evidence bounded" in note for note in bounded["limitations"])


def test_the_byte_bound_still_limits_linked_context_and_says_so(accepted, settings):
    helpers = "".join(f"int build_{index}(char *out) {{\n  /* {'y' * 400} */\n  out[0] = 0;\n  return 0;\n}}\n"
                      for index in range(4))
    calls = "".join(f"  build_{index}(cmd);\n" for index in range(4))
    source = f"{helpers}int run(void) {{\n  char cmd[64];\n{calls}  return system(cmd);\n}}\n"
    roomy = _c_package(accepted, settings, source, "V1.2.5", max_evidence_bytes=1_000_000)
    question, = (item for item in roomy["proof_obligations"] if item["supported"])
    assert len(roomy["evidence_references"]) == 5
    tight = _c_package(accepted, settings, source, "V1.2.5", max_evidence_bytes=1)
    assert [item["evidence_id"] for item in tight["evidence_references"]] == question["evidence_ids"]
    assert any("4 accepted records are reachable only through expansion" in note for note in tight["limitations"])
    assert set(tight["expansion_identities"]) == set(roomy["expansion_identities"])
