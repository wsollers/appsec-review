"""Real accepted-review, gate seal and certificate readers on inert producer artifacts."""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs import verifier_results_view
from appsec_review.jobs.accepted_review import accepted_handoff_binding
from appsec_review.jobs.accepted_review import REVIEW_JOB, load_accepted_review
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.jobs.job_final_publication_gate import job, verify
from appsec_review.jobs.job_final_report_publication.render import render_markdown
from appsec_review.jobs.job_final_report_publication.report import build_report, report_schema_name
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.observability import EventLog
from appsec_review.reporting.executive_report import executive_document, render_executive_html, with_attached_records
from appsec_review.reporting.model import Heading
from appsec_review.review.models import IntegrityError
from appsec_review.review.packages import PackageSettings, assemble_packages, publish_packages, verify_package_manifest
from appsec_review.review.scope import accept_manifest
from appsec_review.review.ship_block import CONFIRMED_WITHOUT_MACHINE_CHECK
from appsec_review.review.verifier_models import ONE_VERIFIER, VerifierSlot
from appsec_review.runtime import UnitContext
from appsec_review.storage import atomic_json
from tests.downstream_contract_fixture import LEGACY_REVIEW_OUTPUTS, fixture as review_fixture
from tests.handoff_fixture import write_fixture_handoff

ROOT = Path(__file__).resolve().parents[3]
GATE = "job_final_publication_gate"


def _put(root, path, document):
    atomic_json(path, document)
    return artifact_ref(root, path)


@pytest.fixture
def gate_case(tmp_path, request):
    case = review_fixture(tmp_path, **getattr(request, "param", {}))
    built = job.build_job(repository_root=ROOT)
    attempt = case.root / "jobs" / GATE / "default" / "attempt_0001"
    attempt.mkdir(parents=True, exist_ok=True)

    def _out_dir(art):
        d = attempt / "out" / art.name
        d.mkdir(parents=True, exist_ok=True)
        return d

    atomic_json(attempt / "claim.json", {"upstream_handoffs": {REVIEW_JOB: case.accepted_review.sha256}})
    context = SimpleNamespace(
        run_root=case.root, attempt_root=attempt, repository_root=ROOT, config=case.config.job(GATE),
        events=EventLog(attempt / "events.jsonl"), upstream_handoffs={REVIEW_JOB: case.accepted_review.sha256},
        resolved_config_sha256=None, output_dir=_out_dir, iter_upstream_gaps=lambda _job_id: iter(()))
    outputs = {}
    certificates = []

    def run(index):
        callback = built.units[index]
        step, task = callback.unit_id.split(".")
        step_p = attempt / step / task
        step_p.mkdir(parents=True, exist_ok=True)
        unit = UnitContext(context, callback.unit_id, step, task, step_p, outputs)
        outputs[callback.unit_id] = callback.handler(unit)
        return outputs[callback.unit_id]

    def certify(document=None):
        result = deepcopy(outputs["acceptance.publish_handoff"])
        if document is not None:
            result["artifact"] = _put(case.root, attempt / "certificate.json", document)
            result["item_count"] = document["package_counts"]["total"]
            result["package_counts"] = document["package_counts"]
        envelope = case.root / "data" / "fixture-handoffs" / GATE / f"certificate_{len(certificates) + 1}.json"
        write_fixture_handoff(case.root, envelope, {
            "job_id": GATE, "outputs": {"acceptance.publish_handoff": result},
            "target_snapshot": case.snapshot,
            "upstream_handoff_sha256": {REVIEW_JOB: case.accepted_review.sha256}})
        bound = accepted_handoff_binding(case.root, GATE)
        assert bound is not None
        reference = bound[1]
        certificates.append(reference)
        return reference

    return SimpleNamespace(case=case, root=case.root, outputs=outputs, run=run, certify=certify,
                           context=context, schemas=SchemaSet(ROOT / job.SCHEMA_ROOT))


def _context_packages(f):
    case = f.case
    assembly = assemble_packages(accept_manifest(f.root), PackageSettings(hunt_max_units=1))
    assert assembly.unit_contexts and any(package.kind == "hunt" for package in assembly.packages)
    accepted = case.accepted_review
    outputs = deepcopy(accepted.handoff["outputs"])
    manifest_path = publish_packages(assembly, f.root / "data" / "context-packages" / "hunt")
    references = [artifact_ref(f.root, manifest_path.parent / entry["path"])
                  for entry in assembly.manifest["unit_contexts"]]
    outputs["packages.assemble_hunt_packages"] = {"artifact": _put(
        f.root, manifest_path.parent / "lane.json", {
            "package_manifest": artifact_ref(f.root, manifest_path),
            "package_manifest_content_sha256": assembly.manifest["content_sha256"],
            "packages": [{"package_id": package.package_id, **artifact_ref(
                f.root, manifest_path.parent / "packages" / f"{package.package_id}.json")}
                for package in assembly.packages if package.lane == "hunt"]})}
    review_ref = outputs["publication.publish_handoff"]["artifact"]
    review = read_bound_json(f.root, review_ref)
    review.update(package_manifest_sha256=assembly.manifest["content_sha256"])
    outputs["publication.publish_handoff"]["artifact"] = _put(f.root, f.root / review_ref["path"], review)
    if "resolving_paths" in accepted.handoff and (f.root / accepted.handoff["resolving_paths"]["result"]).exists():
        (f.root / accepted.handoff["resolving_paths"]["result"]).unlink()
    case.accepted_review = case.publish(
        REVIEW_JOB, outputs,
        datasets=LEGACY_REVIEW_OUTPUTS,
        upstream=accepted.handoff["upstream_handoff_sha256"])
    f.context.upstream_handoffs[REVIEW_JOB] = case.accepted_review.sha256
    return references, manifest_path


def _publish(f):
    for index in range(3):
        f.run(index)
    f.certify()
    accepted, gate = verify.load_accepted_gate(f.root, f.schemas)
    bound = accepted_handoff_binding(f.root, GATE)
    assert bound is not None and accepted == bound[0]
    return gate


def _invalidate_live_inputs(f):
    for producer in (REVIEW_JOB, "job_poc_generation", "job_remediation_planning",
                     "job_remediation_validation", "job_dossier_publication"):
        cur = f.root / "jobs" / producer / "default" / "current"
        if cur.is_symlink() or cur.exists():
            cur.unlink()
    f.case.config.source_path.write_text("invalid live configuration", encoding="utf-8")


def test_gate_certificate_retains_every_verified_unit_context_without_inlining_it(gate_case):
    f = gate_case
    references, _ = _context_packages(f)
    verified = load_accepted_review(f.root, SchemaSet(ROOT / SCHEMA_DIRECTORY), max_packages=10)
    gate = _publish(f)
    for reference in references:
        assert verified.document["bindings"].count(reference) == 1
        assert gate["bindings"].count(reference) == 1
    assert "unit_contexts" not in gate and "_decision_audit" not in gate
    assert gate["package_counts"]["total"] == 1
    assert gate["status"] == "PUBLISHABLE_WITH_LIMITATIONS"
    assert any(row["limitation_id"] == "decision_audit_not_run" for row in gate["limitations"])
    _invalidate_live_inputs(f)
    assert verify.load_accepted_gate(f.root, f.schemas)[1] == gate


@pytest.mark.parametrize("gate_case", [{"long_lists": 257}], indirect=True, ids=["257-more"])
def test_a_finding_with_more_than_256_evidence_and_gap_entries_passes_the_gate(gate_case):
    finding = gate_case.case.finding
    row, = _publish(gate_case)["packages"]
    for published, produced in (("direct_evidence",) * 2, ("analyst_assessed_evidence",) * 2, ("gap_ids", "gaps")):
        assert len(row[published]) >= 257
        assert row[published] == finding[produced]


@pytest.mark.parametrize("gate_case", [{"two_verifiers": True}], indirect=True, ids=["two-verifiers"])
def test_two_confirmations_pass_the_gate_and_a_split_is_reported_apart(gate_case):
    f = gate_case
    gate = _publish(f)
    row, = gate["packages"]
    assert row["claim_id"] == f.case.finding["claim_id"] and row["state"] == "confirmed"
    assert [(item["model"], item["result"]) for item in row["independence"]["verifiers"]] == [
        ("claude-opus-5.6", "confirm"), ("gemini-4-neon", "confirm")]
    assert row["independence"]["verifier_model_distinct"] is True
    assert len(row["direct_evidence"]) == len(set(row["direct_evidence"])) == 2 * f.case.relations_per_verifier

    results = verifier_results_view.certified(f.root, gate)
    split, = results["claims"]
    assert split["outcome"] == "verifiers_disagree" and split["claim_id"] != row["claim_id"]
    assert results["counts"]["review"] == {"confirmed": 1, "verifiers_disagree": 1}

    published = f.outputs["acceptance.publish_handoff"]["artifact"]
    report = build_report(gate, gate_handoff=published, gate_document=published)
    assert f.schemas.errors(report_schema_name(report), report) == []
    shown = with_attached_records(report, verifier_results=results)
    markdown = render_markdown(shown, evidence_ids=8, gap_ids=8)
    findings, _, rest = markdown.partition(f"## {verifier_results_view.TITLE}")
    assert split["claim_id"] not in findings and split["claim_id"] in rest
    assert "verifiers: claude-opus-5.6 confirms, gemini-4-neon confirms" in findings
    assert "gemini-4-neon: rejects - Synthetic contradicted reason. \\[src/parse.c:1-3\\]" in rest
    html = render_executive_html(shown, ())
    assert verifier_results_view.TITLE in html and "Verifiers disagree" in html


@pytest.mark.parametrize("gate_case", [{"two_verifiers": True, "machine_check": "machine_check:not_analysed"}],
                         indirect=True, ids=["unchecked"])
def test_a_joint_confirmation_without_a_machine_check_is_reported_as_that(gate_case):
    f = gate_case
    gate = _publish(f)
    row, = gate["packages"]
    assert (row["state"], row["label"], row["bucket"]) == (
        "supported", "confirmed_without_machine_check", "verification_backlog")
    assert row["missing_predicates"] == ["missing_or_ineffective_guard"]
    assert row["ship_block"]["status"] != "ship_blocking"
    assert CONFIRMED_WITHOUT_MACHINE_CHECK in row["ship_block"]["reasons"]
    assert "claim_not_confirmed" not in row["ship_block"]["reasons"]

    published = f.outputs["acceptance.publish_handoff"]["artifact"]
    report = build_report(gate, gate_handoff=published, gate_document=published)
    assert f.schemas.errors(report_schema_name(report), report) == []
    assert report["findings"] == [] and sum("not machine-proven" in notice for notice in report["notices"]) == 1
    results = verifier_results_view.certified(f.root, gate)
    assert results["counts"]["review"] == {"confirmed_without_machine_check": 1, "verifiers_disagree": 1}
    shown = with_attached_records(report, verifier_results=results)
    markdown, html = render_markdown(shown, evidence_ids=8, gap_ids=8), render_executive_html(shown, ())
    count = ("1 of 1 backlog findings: confirmed by all verifiers, machine check missing. They need a human decision "
             "before shipping.")
    assert "not machine-proven" in markdown and "Confirmed by all verifiers, machine check missing" in html
    assert count in markdown and count in html
    # The claim stands between the confirmed issues and the open ones, with what a person needs to judge it.
    title = verifier_results_view.UNCHECKED_TITLE
    confirmed, _, after = markdown.partition(f"## {title}\n")
    listed, _, later = after.partition("\n## ")
    assert f"- {title.lower()}: 1 (" in confirmed and "## Findings (confirmed)" in confirmed
    assert later.startswith("Attack chains") and f"## {verifier_results_view.TITLE}" in later
    for part in (f"Claim: {row['claim_id']}", "Place: src/parse.c:1-3", "Verifier 1: claude-opus-5.6: confirms",
                 "Verifier 2: gemini-4-neon: confirms",
                 "Automatic check: machine check missing: no recorded guard or range fact is tied to the access itself"):
        assert part in listed, part
    assert html.index('id="findings"') < html.index('id="confirmed-unchecked"') < html.index('id="card-B01"')
    document = executive_document(shown)
    headings = [block.text for block in document.blocks if isinstance(block, Heading)]
    assert headings.index("Technical findings") + 1 == headings.index(title)
    # No sentence calls the finding unconfirmed or its verifiers absent.
    for text in (markdown, html):
        for wrong in ("(unconfirmed)", "unconfirmed finding package", "Supported but not independently confirmed",
                      "unconfirmed verification backlog", "Verifier independence: no", "No independent decision recorded",
                      "for unconfirmed claims"):
            assert wrong not in text, wrong


def test_a_review_with_one_verifier_says_so_and_has_no_split_section(gate_case):
    f = gate_case
    gate = _publish(f)
    assert verifier_results_view.certified(f.root, gate) is None
    published = f.outputs["acceptance.publish_handoff"]["artifact"]
    markdown = render_markdown(build_report(gate, gate_handoff=published, gate_document=published),
                               evidence_ids=8, gap_ids=8)
    assert f"verifiers: {ONE_VERIFIER}" in markdown
    assert verifier_results_view.TITLE not in markdown


def test_the_report_names_the_claims_that_the_only_verifier_left_open(gate_case):
    f = gate_case
    gate = _publish(f)
    published = f.outputs["acceptance.publish_handoff"]["artifact"]
    rejected = {"claim_id": "claim-rejected", "verifier_objection": {
        "provider": "p", "model": "model-one", "reason": "The loader rejects the size.",
        "cited": [{"relation_id": "r", "predicate": "missing_or_ineffective_guard", "entity_id": "e",
                   "locator": "src/load.c:10-12"}]}}
    unread = {"claim_id": "claim-unread", "checks_elsewhere": {"unread": ["src/image.c:7 in open_image"]}}
    results = verifier_results_view.build(
        run_id=gate["run_id"], ledger_head_sha256="0" * 64, slots=[VerifierSlot("one", "p", "model-one")],
        adjudications=[rejected, unread, {"claim_id": "claim-decided"}], titles={"claim-rejected": "Too many rows"})
    report = with_attached_records(build_report(gate, gate_handoff=published, gate_document=published),
                                   verifier_results=results)
    for text in (render_markdown(report, evidence_ids=8, gap_ids=8), render_executive_html(report, ())):
        assert verifier_results_view.TITLE_ONE in text and verifier_results_view.TITLE not in text
        for words in ("not confirmed: the verifier disagrees", "The loader rejects the size.", "src/load.c:10-12",
                      "Too many rows", "src/image.c:7"):
            assert words in text, words
        assert "claim-decided" not in text


@pytest.mark.parametrize("mutation", ["changed", "missing"])
def test_sealed_snapshot_rejects_later_unit_context_damage(gate_case, mutation):
    f = gate_case
    references, manifest = _context_packages(f)
    gate = _publish(f)
    _invalidate_live_inputs(f)
    path = f.root / references[0]["path"]
    if mutation == "changed":
        path.write_bytes(b"changed unit context")
    else:
        path.unlink()
    with pytest.raises(IntegrityError):
        verify_package_manifest(manifest, run_root=f.root)
    with pytest.raises(IntegrityError, match="artifact.*(changed|missing)"):
        verify.verify_gate_snapshot(f.root, gate)
    with pytest.raises(IntegrityError, match="artifact.*(changed|missing)"):
        verify.load_accepted_gate(f.root, f.schemas)


def _contradiction(document, mutation):
    row = document["packages"][0]
    identity = row["finding_package_id"]
    if mutation == "bucket_swap":
        document["buckets"]["publishable"] = []
        document["buckets"]["verification_backlog"] = [identity]
    elif mutation == "bucket_counts":
        document["package_counts"].update(publishable=0, withheld=1)
    elif mutation == "count_sum":
        document["package_counts"]["withheld"] = 1
    elif mutation == "wrong_state_bucket":
        row["bucket"] = "verification_backlog"
        document["buckets"]["publishable"] = []
        document["buckets"]["verification_backlog"] = [identity]
        document["package_counts"].update(publishable=0, verification_backlog=1)
    elif mutation == "invented_withholding":
        row.update(bucket="withheld", withheld_reasons=["poc_outcome_unavailable"])
        document["buckets"]["publishable"] = []
        document["buckets"]["withheld"] = [identity]
        document["package_counts"].update(publishable=0, withheld=1)
    elif mutation == "unreported_withholding":
        row["poc"] = {"status": "compile_verified", "result_id": None}
    elif mutation == "extraneous_reason":
        row["withheld_reasons"] = ["attack_chain_unavailable"]
    elif mutation == "duplicate_identity":
        duplicate = {**deepcopy(row), "bucket": "verification_backlog"}
        document["packages"].append(duplicate)
        document["buckets"]["verification_backlog"] = [identity]
        document["package_counts"].update(total=2, verification_backlog=1)
    elif mutation == "omitted_bucket":
        document["buckets"]["publishable"] = []
    elif mutation == "duplicate_bucket":
        document["buckets"]["verification_backlog"] = [identity]
    elif mutation == "dropped_package":
        document["packages"] = []
        document["buckets"]["publishable"] = []
        document["package_counts"].update(total=0, publishable=0)
    elif mutation == "erased_limitations":
        document["limitations"] = []
        document["status"] = "PUBLISHABLE"
    else:
        raise AssertionError(mutation)


@pytest.mark.parametrize("mutation", [
    "bucket_swap", "bucket_counts", "wrong_state_bucket", "duplicate_identity",
    "dropped_package", "erased_limitations",
])
def test_gate_seal_rejects_rehashed_classification_disagreement(gate_case, mutation):
    f = gate_case
    f.run(0)
    result = f.run(1)
    classified = read_bound_json(f.root, result["artifact"])
    _contradiction(classified, mutation)
    result["artifact"] = _put(f.root, f.root / result["artifact"]["path"], classified)
    with pytest.raises(IntegrityError, match="classification.*verified review"):
        f.run(2)
    assert "acceptance.publish_handoff" not in f.outputs


@pytest.mark.parametrize("mutation", [
    "bucket_swap", "bucket_counts", "count_sum", "wrong_state_bucket", "invented_withholding",
    "unreported_withholding", "extraneous_reason", "duplicate_identity", "omitted_bucket", "duplicate_bucket",
])
def test_certificate_reader_rejects_schema_valid_accounting_contradictions(gate_case, mutation):
    f = gate_case
    gate = _publish(f)
    _contradiction(gate, mutation)
    assert not f.schemas.errors("final-publication-gate", gate)
    f.certify(gate)
    _invalidate_live_inputs(f)
    with pytest.raises(IntegrityError, match="gate package"):
        verify.load_accepted_gate(f.root, f.schemas)
