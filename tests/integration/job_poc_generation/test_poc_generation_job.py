"""PoC edge cases over an accepted offline review with scripted candidate permutations.

The PoC job consumes the review directly, using a scripted writer and compiler boundary adapter.
The final gate certifies its artifacts before the report reads only that gate snapshot. No model,
container or Dagster is invoked, and generated code is never executed.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.indexing.inventory import InventoryInputs, build_inventory
from appsec_review.indexing.store import accepted_handoff
from appsec_review.inference.errors import ProviderError
from appsec_review.inference.recording import ModelReplayMiss
from appsec_review.jobs.accepted_review import accepted_handoff_binding
from appsec_review.jobs.job_final_report_publication.report import POC_REASON
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation import build_job
from appsec_review.jobs.job_poc_generation.job import PRODUCES as POC_PRODUCES
from appsec_review.review.models import IntegrityError
from appsec_review.runtime.artifacts import resolve_current_attempt, unit_step_dir, unseal_tree
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.storage import file_sha256
from tests import poc_support
from tests.final_report_support import GATE, REPORT, Chain as _BaseChain
from tests.fixtures.poc_generation import relay
from tests.poc_chain import BASIS, POC, PocChain, Writer, build_chain, generated_text, ast_by_source

ROOT = Path(__file__).resolve().parents[3]
CLAIM_DIR = f"jobs/{POC}/default"


def _find_attempt_file(att: Path, unit: str, name: str) -> Path:
    step_candidate = unit_step_dir(att, unit) / name
    if step_candidate.is_file():
        return step_candidate
    out_root = att / "out"
    if out_root.is_dir():
        matches = sorted(p for p in out_root.rglob(name) if p.is_file())
        if matches:
            return matches[0]
    return step_candidate


for _cls in (PocChain, _BaseChain):
    _orig_uf = _cls.unit_file

    def _make_patched(orig):
        def _patched(self, job_id: str, unit: str, name: str) -> Path:
            cur = resolve_current_attempt(self.run_root, job_id, "default")
            if cur is not None:
                return _find_attempt_file(cur, unit, name)
            return orig(self, job_id, unit, name)
        return _patched

    _cls.unit_file = _make_patched(_orig_uf)  # type: ignore[method-assign]



def _repin_decision_audit_files(
    run_root: Path,
    cur: Path,
    old_handoff_sha: str,
    new_handoff_sha: str,
    updates: dict[Path, bytes],
) -> None:
    from appsec_review.storage import canonical_json

    def _replace_sha(node):
        if isinstance(node, dict):
            for k, v in list(node.items()):
                if v == old_handoff_sha:
                    node[k] = new_handoff_sha
                else:
                    _replace_sha(v)
        elif isinstance(node, list):
            for item in node:
                _replace_sha(item)

    manifest_path = cur / "artifacts" / "decision-audit" / "manifest.json"
    if not manifest_path.is_file():
        manifest_path = cur / "out" / "review_decision_audit" / "manifest.json"
    if not manifest_path.is_file():
        return

    manifest = json.loads(manifest_path.read_bytes())
    record_map: dict[str, tuple[str, str]] = {}
    out_shard_dirs = {
        "decision": cur / "out" / "review_decisions",
        "verification_coverage": cur / "out" / "review_verification_coverage",
        "decision_basis": cur / "out" / "review_decision_bases",
    }

    for shard in sorted(manifest["shards"], key=lambda s: s["kind"] == "decision_basis"):
        shard_path = run_root / shard["path"]
        raw_lines = shard_path.read_bytes().splitlines()
        updated_rows: list[tuple[str, str, bytes]] = []
        for raw_line in raw_lines:
            row = json.loads(raw_line)
            old_id = row["record_id"]
            prefix = old_id.rsplit("-", 1)[0]
            _replace_sha(row)
            if shard["kind"] == "decision_basis":
                for d_ref in row["decisions"]:
                    if d_ref["record_id"] in record_map:
                        d_ref["record_id"], d_ref["sha256"] = record_map[d_ref["record_id"]]
                row["decisions"].sort(key=lambda item: (item["kind"], item["record_id"], item["sha256"]))
                v_val = row["verification"]["value"]
                if v_val is not None and v_val["record_id"] in record_map:
                    v_val["record_id"], v_val["sha256"] = record_map[v_val["record_id"]]
            body = {k: v for k, v in row.items() if k != "record_id"}
            new_id = f"{prefix}-{hashlib.sha256(canonical_json(body)).hexdigest()}"
            row["record_id"] = new_id
            line_bytes = canonical_json(row)
            new_sha = hashlib.sha256(line_bytes).hexdigest()
            record_map[old_id] = (new_id, new_sha)
            updated_rows.append((new_id, new_sha, line_bytes))

        # Preserve sorted-by-record_id invariant if the original shard was sorted by record_id.
        orig_ids = [r["record_id"] for r in shard["records"]]
        if orig_ids == sorted(orig_ids):
            updated_rows.sort(key=lambda t: t[0])

        shard_bytes = b"".join(t[2] for t in updated_rows)
        shard["sha256"] = hashlib.sha256(shard_bytes).hexdigest()
        shard["byte_count"] = len(shard_bytes)
        shard["records"] = [
            {"kind": shard["kind"], "record_id": r_id, "sha256": r_sha}
            for r_id, r_sha, _ in updated_rows
        ]
        updates[shard_path] = shard_bytes
        mirror_dir = out_shard_dirs.get(shard["kind"])
        if mirror_dir is not None and (mirror_dir / shard_path.name).is_file():
            updates[mirror_dir / shard_path.name] = shard_bytes

    _replace_sha(manifest["origin"])
    m_body = {k: v for k, v in manifest.items() if k != "record_id"}
    manifest["record_id"] = "audit-manifest-" + hashlib.sha256(canonical_json(m_body)).hexdigest()
    manifest_bytes = canonical_json(manifest)
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    for mp in (
        cur / "artifacts" / "decision-audit" / "manifest.json",
        cur / "out" / "review_decision_audit" / "manifest.json",
    ):
        if mp.is_file():
            updates[mp] = manifest_bytes

    for pp in (
        cur / "artifacts" / "decision-audit" / "publication.json",
        cur / "out" / "review_audit_metadata" / "publication.json",
    ):
        if pp.is_file():
            pub = json.loads(pp.read_bytes())
            _replace_sha(pub)
            if isinstance(pub.get("manifest"), dict):
                pub["manifest"]["record_id"] = manifest["record_id"]
                pub["manifest"]["sha256"] = manifest_sha
            updates[pp] = canonical_json(pub)


if not getattr(PocChain.inject, "_audit_patched", False):
    def _patched_inject(self, candidates):
        from appsec_review.storage import canonical_json
        from tests.final_report_support import JOB, repin

        cur = resolve_current_attempt(self.run_root, JOB, "default")
        assert cur is not None
        unseal_tree(cur)
        handoff = self.handoff(JOB)
        artifact = handoff["outputs"]["publication.publish_handoff"]["artifact"]
        review_path = self.run_root / artifact["path"]
        old_sha = hashlib.sha256(review_path.read_bytes()).hexdigest()
        review = json.loads(review_path.read_text(encoding="utf-8"))
        if candidates is None:
            review.pop("poc_candidates", None)
        else:
            review["poc_candidates"] = [dict(item) for item in candidates]
        payload = canonical_json(review)
        new_sha = hashlib.sha256(payload).hexdigest()
        updates: dict[Path, bytes] = {review_path: payload}
        out_dir = cur / "out"
        if out_dir.is_dir():
            for candidate_file in out_dir.rglob(review_path.name):
                if candidate_file.is_file():
                    updates[candidate_file] = payload
        if old_sha != new_sha:
            _repin_decision_audit_files(self.run_root, cur, old_sha, new_sha, updates)
        repin(cur, updates)

    _patched_inject._audit_patched = True  # type: ignore[attr-defined]
    PocChain.inject = _patched_inject  # type: ignore[method-assign]


@pytest.fixture(scope="module")
def chain(tmp_path_factory):
    root = tmp_path_factory.mktemp("poc-chain")
    return build_chain(root / "review", root / "logs", max_candidates=2, compile_check="true")


def freeze(chain, tmp_path_factory, **values) -> SimpleNamespace:
    """A copy of the finished run, so a later scenario's restore cannot disturb what these tests read."""
    target = tmp_path_factory.mktemp("frozen") / "runs"
    shutil.copytree(chain.run_root.parent, target, symlinks=True)
    return SimpleNamespace(run_root=target / chain.run_root.name, chain=chain, **values)


def read(frozen, relative):
    return json.loads((frozen.run_root / relative).read_text(encoding="utf-8"))


def attempt_root(frozen, job=POC):
    cur = resolve_current_attempt(frozen.run_root, job, "default")
    if cur is not None:
        return cur
    inst = frozen.run_root / "jobs" / job / "default"
    if inst.is_dir():
        attempts = sorted(p for p in inst.iterdir() if p.is_dir() and p.name.startswith("attempt_"))
        if attempts:
            return attempts[-1]
    return sorted((frozen.run_root / "data" / "jobs" / job / "attempts").iterdir())[-1]


def unit_json(frozen, unit, name, job=POC):
    return json.loads(_find_attempt_file(attempt_root(frozen, job), unit, name).read_text(encoding="utf-8"))


def handoff_of(frozen, job=POC):
    bound = accepted_handoff_binding(frozen.run_root, job)
    assert bound is not None, f"missing accepted handoff for {job}"
    return dict(bound[0].handoff)


def summary_of(frozen):
    published = handoff_of(frozen)["outputs"]["publish.publish_handoff"]
    return published, read(frozen, published["artifact"]["path"])


def rows_of(frozen):
    return {row["claim_id"]: row for row in summary_of(frozen)[1]["candidates"]}


def scenario(chain, tmp_path_factory, candidates, scripts, executor=None, *, report=False, **kwargs):
    """Restore the accepted review, add candidates, run PoC and optionally certify and publish."""
    chain.prepare(candidates)
    writer = Writer(scripts)
    executor = executor or poc_support.FakeExecutor(ast_by_source)
    outcome = chain.run_poc(writer, executor, **kwargs)
    if report:
        chain.run_report()
    return freeze(chain, tmp_path_factory, writer=writer, executor=executor, outcome=outcome,
                  candidates=candidates, unit=chain.built["unit"])


# --------------------------------------------------------------------------------------------- the mixed run


@pytest.fixture(scope="module")
def mixed(chain, tmp_path_factory):
    """Candidate 1 is good, candidate 2 lacks a trigger, and the third is beyond the bound."""
    a = chain.findings[0]["claim_id"]
    candidates = [chain.candidate(0), chain.candidate(1, basis={**BASIS, "trigger": []}), chain.candidate(2)]
    return scenario(chain, tmp_path_factory, candidates, {a: [relay.answer()]}, report=True)


def test_the_job_publishes_one_handoff_with_every_attempted_candidate_and_names_the_bound(mixed) -> None:
    published, summary = summary_of(mixed)
    assert published["schema"] == "appsec-review/poc-generation-handoff/2" and published["item_count"] == 2
    assert {"schema", "artifact", "item_count", "gaps", "terminal_status"} <= set(published)   # what a handoff keeps
    counts = summary["counts"]
    assert counts["candidates"] == 2 and counts["omitted"] == 1
    assert counts["by_status"]["compile_verified"] == 1 and counts["by_status"]["insufficient_evidence"] == 1
    assert any(gap.startswith("candidate_bound_reached") for gap in published["gaps"])
    assert published["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert [row["claim_id"] for row in summary["candidates"]] == [mixed.candidates[0]["claim_id"],
                                                                  mixed.candidates[1]["claim_id"]]
    assert summary["omitted_claims"] == [mixed.candidates[2]["claim_id"]]
    assert "gate_handoff" not in summary["upstream"]
    assert summary["upstream"]["review_handoff"]["path"].startswith(("jobs/job_inference_security_review/", "data/jobs/job_inference_security_review/"))
    assert summary["execution_policy"] == "nothing is linked into an executable and nothing is run"


def test_a_verified_candidate_has_the_four_files_and_the_handoff_binds_their_hashes(mixed) -> None:
    claim = mixed.candidates[0]["claim_id"]
    row = rows_of(mixed)[claim]
    assert row["status"] == "compile_verified" and row["finding_package"]["finding_package_id"].startswith("finding-")
    directory = (mixed.run_root / row["files"]["source"]["path"]).parent
    assert sorted(path.name for path in directory.iterdir()) == [
        "README.md", "compile.json", f"{relay.TEST_NAME}.cpp", "provenance.json"]
    for key, name in (("source", f"{relay.TEST_NAME}.cpp"), ("compile", "compile.json"), ("readme", "README.md"),
                      ("provenance", "provenance.json")):
        reference = row["files"][key]
        assert reference["path"].startswith(CLAIM_DIR + "/")
        assert reference["path"].endswith(f"/candidates/{claim}/{name}")
        assert file_sha256(mixed.run_root / reference["path"]) == reference["sha256"]
    source = (mixed.run_root / row["files"]["source"]["path"]).read_text(encoding="utf-8")
    assert source == generated_text(claim, mixed.candidates[0]["package_id"], relay.GOOD_TEST, relay.GOOD_CONTROL)
    assert "int main" not in source and source.count("#include") == 2
    assert row["functions"] == {"test_function": relay.TEST_NAME, "negative_control": relay.CONTROL_NAME,
                                "expected_observation": row["functions"]["expected_observation"]}
    assert len(row["description"]) <= 300 and row["description"].startswith("compile_verified: poc_parse_header")
    assert row["execution"] == "not_performed_by_policy" and row["runtime_verified"] is False


def test_compile_json_records_the_policy_the_commands_and_the_symbol_check(mixed) -> None:
    claim = mixed.candidates[0]["claim_id"]
    record = read(mixed, rows_of(mixed)[claim]["files"]["compile"]["path"])
    assert record["status"] == "compile_verified" and record["policy"]["verdict"] == "passed"
    assert [step["name"] for step in record["steps"]] == [
        "syntax", "object", "sanitized_object", "undefined_symbols", "project_symbols", "runtime_symbols"]
    assert all(step["exit_code"] == 0 for step in record["steps"])
    assert record["symbol_check"]["unresolved"] == [] and record["translation_unit"]["basis"] == "exact"
    assert record["translation_unit"]["source"] == "src/packet.cpp" and "argv" not in json.dumps(record)
    schemas = SchemaSet(ROOT / "docs" / "schemas" / "poc-generation")
    assert schemas.errors("compile-record", record) == []


def test_the_readme_and_provenance_tie_the_files_to_their_inputs(mixed) -> None:
    claim = mixed.candidates[0]["claim_id"]
    row = rows_of(mixed)[claim]
    readme = (mixed.run_root / row["files"]["readme"]["path"]).read_text(encoding="utf-8")
    assert "`compile_verified`" in readme and relay.TEST_NAME in readme and relay.CONTROL_NAME in readme
    assert "It never ran it" in readme and "does not contradict the finding" in readme
    assert "## Breakpoints" in readme and "relay::parse_header" in readme and "## Source" in readme
    provenance = read(mixed, row["files"]["provenance"]["path"])
    assert SchemaSet(ROOT / "docs" / "schemas" / "poc-generation").errors("provenance", provenance) == []
    assert provenance["source_sha256"] == row["files"]["source"]["sha256"]
    assert provenance["brief_sha256"] == row["brief"]["sha256"] and provenance["writer_receipt_sha256"] == \
        row["writer_receipt"]["sha256"]
    assert provenance["poc_basis_sha256"] == mixed.candidates[0]["poc_basis"]["sha256"]
    assert provenance["package_sha256"] and provenance["settings_sha256"] == poc_support.settings(max_candidates=2, build={**poc_support.settings_table()["build"], "compile_check": True}).settings_sha256()
    assert (mixed.run_root / "data" / "guidance" / provenance["guidance_bundle_sha256"] / "prompt.md").is_file()
    assert provenance["model"]["model"] == "claude-haiku-5-5"
    assert provenance["source_tree"]["build_unit_id"].startswith("build-unit-")
    assert provenance["upstream"]["review_handoff"] == summary_of(mixed)[1]["upstream"]["review_handoff"]


def test_the_brief_carries_the_finding_the_basis_the_declarations_and_the_build_facts(mixed) -> None:
    claim = mixed.candidates[0]["claim_id"]
    row = rows_of(mixed)[claim]
    brief = read(mixed, row["brief"]["path"])
    assert brief["schema"] == "appsec-review/poc-writer-brief/1" and brief["claim"]["state"] == "confirmed"
    assert brief["poc_basis"] == mixed.candidates[0]["poc_basis"]["brief"]
    assert set(brief["poc_basis_labels"]) == set(BASIS["entry"] + BASIS["path"])
    assert sorted(row["label"] for row in brief["poc_basis_labels"].values()) == ["E1", "F1", "F2"]
    assert brief["sink"] == {"name": relay.SINK, "path": "src/packet.cpp", "line": 7, "symbol": "asr:symbol:" + "4" * 64}
    text = "\n".join(line for item in brief["declarations"] for line in item["text"])
    assert "parse_header(const std::uint8_t *data, std::size_t size, Header &out);" in text and "char name[16];" in text
    facts = brief["build_facts"]
    assert facts["compiler"] == "clang++" and facts["standard"] == "-std=c++17" and facts["include_paths"] == [
        "target:include"]
    assert "-DNDEBUG" in facts["defines"] and brief["limits"]["max_function_lines"] == 80
    assert "memset" in brief["limits"]["allowed_standard_calls"] and brief["gaps"] == []
    request = mixed.writer.requests[0]
    assert request.task_input["input"] == brief and request.task_input["output_schema"] == \
        "appsec-review/poc-writer-answer/1"
    assert len(mixed.writer.requests) == 1                        # only the attempted, applicable candidate


def test_a_candidate_the_job_cannot_attempt_gets_a_status_and_no_files(mixed) -> None:
    claim = mixed.candidates[1]["claim_id"]
    row = rows_of(mixed)[claim]
    assert row["status"] == "insufficient_evidence" and "trigger" in row["reason"]
    assert row["files"] is None and row["functions"] is None and row["brief"] is None
    assert not (mixed.run_root / CLAIM_DIR / claim).exists()
    assert mixed.candidates[2]["claim_id"] not in rows_of(mixed)
    assert not (mixed.run_root / CLAIM_DIR / mixed.candidates[2]["claim_id"]).exists()


def test_nothing_is_linked_or_run_and_the_accepted_workspace_is_untouched(mixed) -> None:
    mixed.executor.assert_nothing_is_linked_or_run()
    names = [call["argv"][0] for call in mixed.executor.calls]
    assert names.count("python3") == 1 and names.count("/usr/bin/clang++") == 3 and names.count("nm") == 3
    assert mixed.executor.calls[0]["argv"][0] == "python3"
    workspace = mixed.chain.workspace
    assert poc_support.manifest_of(workspace) == mixed.unit.workspace_manifest
    for scratch in attempt_root(mixed).rglob("scratch/*"):
        raise AssertionError(f"a scratch workspace was left behind: {scratch}")
    assert not list(workspace.rglob(".appsec-poc"))


def test_the_job_reads_no_target_tree(mixed) -> None:
    job = build_job(repository_root=ROOT)
    assert job.target_access == TargetAccess.ACCEPTED_EVIDENCE
    status = read(mixed, f"{attempt_root(mixed).relative_to(mixed.run_root)}/status.json")
    assert status.get("source_fingerprint") in {None, "none"}
    assert accepted_handoff(mixed.run_root, "job_inference_security_review") is not None


def test_every_file_the_job_writes_is_claimed_by_a_dataset_declaration(mixed) -> None:
    steps = tuple(load_config(mixed.chain.config).job(POC).steps)
    inventory = build_inventory(InventoryInputs(
        run_root=mixed.run_root,
        run_id=mixed.run_root.name,
        target_snapshot="frozen",
        job_steps={POC: steps},
        artifacts={POC: POC_PRODUCES},
        handoffs={POC: accepted_handoff(mixed.run_root, POC)},
    ))
    violations = [v for v in inventory["audit"]["violations"] if v["job_id"] == POC or POC in v["subject"]]
    assert violations == []
    kinds = {row["output_kind"] for row in inventory["rows"] if row["job_id"] == POC}
    assert {art.name for art in POC_PRODUCES} <= kinds


def test_the_writer_receipt_records_hashes_and_the_validated_answer_never_a_prompt(mixed) -> None:
    claim = mixed.candidates[0]["claim_id"]
    receipt = read(mixed, rows_of(mixed)[claim]["writer_receipt"]["path"])
    assert receipt["claim_id"] == claim and receipt["status"] == "answered"
    assert receipt["brief_sha256"] == rows_of(mixed)[claim]["brief"]["sha256"] and receipt["result_sha256"]
    assert "parse_header" not in json.dumps(receipt)


def test_poc_and_report_emit_exact_bounded_status_and_certified_output_metrics(mixed) -> None:
    def event(job, name):
        att = attempt_root(mixed, job)
        records = []
        for log_file in sorted(att.rglob("events.jsonl")):
            records.extend(json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip())
        pipeline_log = mixed.run_root / "logs" / "pipeline.jsonl"
        if pipeline_log.is_file():
            records.extend(
                json.loads(line)
                for line in pipeline_log.read_text(encoding="utf-8").splitlines()
                if line.strip() and json.loads(line).get("job_id") == job
            )
        return next(record for record in records if record.get("event") == name or record.get("event_type") == name)

    published = event(POC, "POC_GENERATION_PUBLISHED")
    assert published["by_status"] == summary_of(mixed)[1]["counts"]["by_status"]
    assert published["candidate_count"] == 2 and published["omitted_count"] == 1
    assert published["compile_verified_count"] == 1 and published["runtime_verified"] is False
    assert published["policy_failure_count"] == published["build_failure_count"] == 0
    gate = event(GATE, "FINAL_PUBLICATION_GATE_CAPABILITIES_VERIFIED")
    report = event(REPORT, "FINAL_REPORT_ASSEMBLED")
    assert gate["attachment_counts"]["poc_generation"] == report["certified_outcome_counts"]["poc_generation"] == 2
    assert report["attachment_count"] == sum(report["certified_outcome_counts"].values())
    assert all(record["duration_ms"] >= 0 for record in (published, gate, report))
    assert all(claim not in str(report) for claim in rows_of(mixed))


# --------------------------------------------------------------------------------------------- the report


def test_the_report_shows_the_poc_outcomes_when_the_poc_job_ran_on_this_gate(mixed) -> None:
    report = unit_json(mixed, "report.assemble", "final-report.json", REPORT)
    outcomes = report["poc_outcomes"]
    assert outcomes["status"] == "available" and outcomes["reason"] == POC_REASON
    assert sorted(item["status"] for item in outcomes["items"]) == ["compile_verified", "insufficient_evidence"]
    first = next(row for row in outcomes["items"] if row["claim_id"] == mixed.candidates[0]["claim_id"])
    assert first["claim_id"] == mixed.candidates[0]["claim_id"] and first["result_id"] is None
    assert first["functions"] == {"test_function": relay.TEST_NAME, "negative_control": relay.CONTROL_NAME}
    assert sorted(first["files"]) == ["compile", "provenance", "readme", "source"] and len(first["description"]) <= 300
    bound_poc = accepted_handoff_binding(mixed.run_root, POC)
    assert bound_poc is not None
    assert outcomes["poc_handoff"]["sha256"] == bound_poc[1]["sha256"] == report["provenance"]["poc_handoff"]["sha256"]
    markdown = _find_attempt_file(attempt_root(mixed, REPORT), "report.render", "final-report.md").read_text(
        encoding="utf-8")
    assert "compile_verified" in markdown and f"`{relay.TEST_NAME}`" in markdown and relay.GOOD_TEST not in markdown
    assert first["files"]["compile"]["path"] in markdown
    published = handoff_of(mixed, REPORT)["outputs"]["acceptance.publish_handoff"]
    assert published["item_count"] >= 1


def test_a_changed_reproducer_file_fails_the_report_never_a_quietly_different_one(chain, tmp_path_factory) -> None:
    claim = chain.findings[0]["claim_id"]
    chain.prepare([chain.candidate(0)])
    chain.run_poc(Writer({claim: [relay.answer()]}))
    source = chain.run_root / chain.rows()[claim]["files"]["source"]["path"]
    unseal_tree(source.parent)
    source.write_text(source.read_text(encoding="utf-8") + "// edited\n", encoding="utf-8")
    with pytest.raises(IntegrityError, match="changed after acceptance"):
        chain.run_report()


def test_without_a_poc_handoff_the_report_is_what_it_was_before_the_job_existed(chain) -> None:
    chain.prepare(None)
    chain.run_report()
    report = chain.read(REPORT, "report.assemble", "final-report.json")
    assert report["poc_outcomes"]["status"] == "none_available" and report["poc_outcomes"]["items"] == []
    assert "poc_handoff" not in report["provenance"]


def test_report_uses_the_gate_snapshot_not_a_later_poc_pointer(chain) -> None:
    claim = chain.findings[0]["claim_id"]
    chain.prepare([chain.candidate(0)])
    chain.run_poc(Writer({claim: [relay.answer()]}))
    chain.run_gate()
    unseal_tree(chain.run_root / "jobs" / POC)
    (chain.run_root / "jobs" / POC / "default" / "current").unlink()
    chain.run_report(refresh_gate=False)
    report = chain.read(REPORT, "report.assemble", "final-report.json")
    assert report["poc_outcomes"]["status"] == "available"
    assert "poc_handoff" in report["provenance"]


# ---------------------------------------------------------------------------------------- other statuses


def test_a_policy_denied_and_a_compile_failed_candidate_keep_their_source_as_data(chain, tmp_path_factory) -> None:
    a, b = chain.findings[0]["claim_id"], chain.findings[1]["claim_id"]
    denied = relay.answer(*relay.VARIANTS["main_defined"][:2])
    executor = poc_support.FakeExecutor(ast_by_source, fail={"poc_san.o": 1})
    run = scenario(chain, tmp_path_factory, [chain.candidate(0), chain.candidate(1)],
                   {a: [denied], b: [relay.answer()]}, executor)
    rows = rows_of(run)
    assert (rows[a]["status"], rows[b]["status"]) == ("policy_denied", "compile_failed")
    # policy_denied: the validators refused it from the AST, so it was never compiled
    refused = read(run, rows[a]["files"]["compile"]["path"])
    assert refused["policy"]["verdict"] == "denied" and refused["steps"] == [] and refused["status"] == "policy_denied"
    rules = {item["rule"] for item in refused["policy"]["violations"]}
    assert rules >= {"standalone_entrypoint"} or rules >= {"entry_point", "unexpected_declaration"}
    assert "int main() { return 0; }" in (run.run_root / rows[a]["files"]["source"]["path"]).read_text(encoding="utf-8")
    assert "## Why a validator refused it" in (run.run_root / rows[a]["files"]["readme"]["path"]).read_text()
    # compile_failed: it passed the validators and then failed under the sanitizer flags
    failed = read(run, rows[b]["files"]["compile"]["path"])
    assert failed["policy"]["verdict"] == "passed" and failed["steps"][-1]["name"] == "sanitized_object"
    assert failed["steps"][-1]["exit_code"] == 1 and "error" in failed["steps"][-1]["diagnostics"][0]
    readme = (run.run_root / rows[b]["files"]["readme"]["path"]).read_text(encoding="utf-8")
    assert "does not contradict the finding" in readme and "`compile_failed`" in readme
    names = [call["argv"][0] for call in executor.calls]
    assert names.count("python3") in (1, 2) and names.count("nm") == 0           # no symbols read after a failure
    executor.assert_nothing_is_linked_or_run()
    published = summary_of(run)[0]
    assert sum(gap.startswith(("claim-")) for gap in published["gaps"]) == 2


def test_writer_declines_unusable_bases_and_missing_answers_are_named_statuses(chain, tmp_path_factory) -> None:
    a, b = chain.findings[0]["claim_id"], chain.findings[1]["claim_id"]
    decline = {"action": "final", "result": {"decline": {"status": "unsafe_to_attempt", "why": "needs a socket"}}}
    no_trigger = {**BASIS, "trigger": []}
    run = scenario(chain, tmp_path_factory, [chain.candidate(0), chain.candidate(1, basis=no_trigger)],
                   {a: [decline]})
    rows = rows_of(run)
    assert rows[a]["status"] == "unsafe_to_attempt" and "needs a socket" in rows[a]["reason"] and rows[a]["files"] is None
    assert rows[b]["status"] == "insufficient_evidence" and "trigger" in rows[b]["reason"]
    assert len(run.writer.requests) == 1 and run.executor.calls == []             # nothing was parsed or compiled


def test_a_writer_that_never_answers_leaves_the_candidate_insufficient_evidence(chain, tmp_path_factory) -> None:
    a = chain.findings[0]["claim_id"]
    run = scenario(chain, tmp_path_factory, [chain.candidate(0)], {a: [TimeoutError("slow"), ProviderError("down")]})
    row = rows_of(run)[a]
    assert row["status"] == "insufficient_evidence" and "writer_" in row["reason"] and row["files"] is None
    assert len(run.writer.requests) == 2
    assert read(run, row["writer_receipt"]["path"])["status"] == "failed"


def test_an_unavailable_build_image_leaves_the_source_as_artifact_generated_with_a_gap(chain, tmp_path_factory) -> None:
    a = chain.findings[0]["claim_id"]
    run = scenario(chain, tmp_path_factory, [chain.candidate(0)], {a: [relay.answer()]},
                   poc_support.FakeExecutor(ast_by_source, unavailable=True))
    row = rows_of(run)[a]
    assert row["status"] == "artifact_generated" and row["files"] is not None and row["gaps"]
    record = read(run, row["files"]["compile"]["path"])
    assert record["status"] == "artifact_generated" and record["policy"]["verdict"] == "not_evaluated"
    assert (run.run_root / row["files"]["source"]["path"]).read_text(encoding="utf-8").count("poc_parse_header") >= 2
    assert summary_of(run)[0]["terminal_status"] == "COMPLETED_WITH_GAPS"


def test_missing_accepted_objects_are_artifact_generated_after_a_clean_compile(chain, tmp_path_factory) -> None:
    a = chain.findings[0]["claim_id"]
    run = scenario(chain, tmp_path_factory, [chain.candidate(0)], {a: [relay.answer()]},
                   poc_support.FakeExecutor(ast_by_source, project=""), unit_kwargs={"objects": ()})
    row = rows_of(run)[a]
    assert row["status"] == "artifact_generated"
    record = read(run, row["files"]["compile"]["path"])
    assert [step["name"] for step in record["steps"][:3]] == ["syntax", "object", "sanitized_object"]
    assert any("project symbols" in gap for gap in record["gaps"])


def test_an_include_outside_the_project_is_refused_before_any_compiler_runs(chain, tmp_path_factory) -> None:
    a = chain.findings[0]["claim_id"]
    bad = relay.answer(includes=(*relay.INCLUDES, "unistd.h"))
    run = scenario(chain, tmp_path_factory, [chain.candidate(0)], {a: [bad]})
    row = rows_of(run)[a]
    assert row["status"] == "policy_denied" and run.executor.calls == []
    record = read(run, row["files"]["compile"]["path"])
    assert [item["rule"] for item in record["policy"]["violations"]] == ["include"]


# ------------------------------------------------------------------------------------ the candidate input


def test_a_review_with_no_candidates_produces_an_empty_valid_handoff(chain) -> None:
    chain.prepare(None)
    chain.run_poc(Writer({}))
    published = chain.handoff(POC)["outputs"]["publish.publish_handoff"]
    summary = chain.summary()
    assert published["terminal_status"] == "SUCCEEDED" and published["item_count"] == 0
    assert published["gaps"] == []
    assert summary["candidates"] == [] and summary["counts"]["candidates"] == 0
    assert SchemaSet(ROOT / "docs" / "schemas" / "poc-generation").errors("poc-generation", summary) == []
    executor = chain.built["executor"]
    assert executor.calls == []
    chain.run_report()
    outcomes = chain.read(REPORT, "report.assemble", "final-report.json")["poc_outcomes"]
    assert outcomes["status"] == "none_available" and "empty eligible scope" in outcomes["reason"]


def test_a_handoff_without_the_required_candidate_field_is_an_integrity_failure(chain) -> None:
    from appsec_review.jobs.accepted_review import load_accepted_review

    chain.restore()
    chain.inject(None)
    with pytest.raises(IntegrityError, match="poc_candidates"):
        load_accepted_review(chain.run_root, SchemaSet(ROOT / "docs" / "schemas" / "inference-security-review"),
                             max_packages=10000)
    assert not (chain.run_root / CLAIM_DIR).exists()


def test_an_empty_candidate_list_is_a_run_with_nothing_to_document_not_a_gap(chain) -> None:
    chain.prepare([])
    chain.run_poc(Writer({}))
    published = chain.handoff(POC)["outputs"]["publish.publish_handoff"]
    assert published["terminal_status"] == "SUCCEEDED" and published["gaps"] == [] and published["item_count"] == 0


@pytest.mark.parametrize("mutate", [
    lambda c: c.candidate(0, finding_package={"finding_package_id": c.findings[0]["finding_package_id"],
                                              "sha256": "0" * 64}),
    lambda c: c.candidate(0, state="supported" if c.findings[0]["state"] == "confirmed" else "confirmed"),
    lambda c: c.candidate(0, claim_id=c.findings[1]["claim_id"]),
    lambda c: c.candidate(0, judge_verdict="partly"),
    lambda c: {**c.candidate(0), "poc_basis": {"sha256": "1" * 64, "brief": c.candidate(0)["poc_basis"]["brief"]}},
    lambda c: {**c.candidate(0), "surprise": True},
])
def test_candidates_that_disagree_with_the_verified_review_fail_the_job(chain, mutate) -> None:
    with pytest.raises(IntegrityError):
        chain.prepare([mutate(chain)])
        chain.run_poc(Writer({}))


def test_the_job_requires_the_accepted_review_not_a_gate(chain) -> None:
    chain.restore()
    unseal_tree(chain.run_root / "jobs" / "job_inference_security_review")
    (chain.run_root / "jobs" / "job_inference_security_review" / "default" / "current").unlink()
    with pytest.raises(IntegrityError, match="accepted job_inference_security_review handoff is required"):
        chain.run_poc(Writer({}))


def test_a_changed_review_artifact_after_the_gate_fails_the_job(chain) -> None:
    chain.prepare([chain.candidate(0)])
    finding = next(chain.run_root.rglob(f"{chain.findings[0]['finding_package_id']}.json"))
    unseal_tree(finding.parent)
    finding.write_text(finding.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(IntegrityError):
        chain.run_poc(Writer({}))


# ------------------------------------------------------------------------------- recording and replay


def test_the_writer_requests_are_recorded_and_replayed_with_identical_keys(chain, tmp_path_factory) -> None:
    from appsec_review.inference.recording import MODE_ENVIRONMENT, REPLAY_ENVIRONMENT, recorded

    a = chain.findings[0]["claim_id"]
    candidates = [chain.candidate(0)]
    chain.prepare(candidates)
    first = Writer({a: [relay.answer()]})
    chain.run_poc(first, infer=recorded(first), env={MODE_ENVIRONMENT: "record"})
    recordings = chain.run_root / "data" / "inference-recordings" / POC
    files = sorted(recordings.glob("*.json"))
    assert len(files) == 1
    document = json.loads(files[0].read_text(encoding="utf-8"))
    assert document["job_id"] == POC and document["request"]["type"] == "ReviewModelRequest"
    assert document["request"]["role"] == "poc_writer" and "<run>" not in json.dumps(document["result"])
    replay_dir = tmp_path_factory.mktemp("replay")
    shutil.copytree(recordings, replay_dir / POC)
    shutil.copyfile(recordings.parent / "recording-root.json", replay_dir / "recording-root.json")

    def never(request, *, timeout_seconds):
        raise AssertionError("the replay must answer from the recording")

    chain.prepare(candidates)
    chain.run_poc(never, infer=recorded(never),
                  env={MODE_ENVIRONMENT: "replay", REPLAY_ENVIRONMENT: str(replay_dir)})
    assert rows_of(SimpleNamespace(run_root=chain.run_root))[a]["status"] == "compile_verified"
    assert issubclass(ModelReplayMiss, RuntimeError)


def test_the_unit_outputs_are_deterministic_across_two_runs_of_the_same_scenario(chain) -> None:
    a = chain.findings[0]["claim_id"]
    results = []
    for _ in range(2):
        chain.prepare([chain.candidate(0)])
        chain.run_poc(Writer({a: [relay.answer()]}))
        row = chain.rows()[a]
        results.append({key: row[key] for key in ("status", "reason", "description", "poc_basis_sha256")} | {
            "source": row["files"]["source"]["sha256"], "brief": row["brief"]["sha256"],
            "readme": row["files"]["readme"]["sha256"]})
    assert results[0] == results[1]
    assert hashlib.sha256(json.dumps(results[0], sort_keys=True).encode()).hexdigest()


# ------------------------------------------------------------------------------ the report contract


def test_the_final_report_schema_accepts_the_poc_block_and_agrees_with_jsonschema(mixed) -> None:
    from copy import deepcopy

    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource

    schemas = {path.name: json.loads(path.read_text(encoding="utf-8"))
               for path in (ROOT / "docs" / "schemas" / "final-report").glob("*.json")}
    registry = Registry().with_resources((schema["$id"], Resource.from_contents(schema)) for schema in schemas.values())
    validator = Draft202012Validator(schemas["final-report-v4.schema.json"], registry=registry)
    closed = SchemaSet(ROOT / "docs" / "schemas" / "final-report")
    report = unit_json(mixed, "report.assemble", "final-report.json", REPORT)
    assert list(validator.iter_errors(report)) == [] and closed.errors("final-report-v4", report) == []
    item_index = next(index for index, item in enumerate(report["poc_outcomes"]["items"])
                      if item["status"] == "compile_verified")
    broken = []
    for edit in (lambda r: r["poc_outcomes"]["items"][item_index].update(status="Done!"),
                 lambda r: r["poc_outcomes"]["items"][item_index].update(claim_id="claim-short"),
                 lambda r: r["poc_outcomes"]["items"][item_index]["files"].pop("source"),
                 lambda r: r["poc_outcomes"]["items"][item_index].update(description=""),
                 lambda r: r["poc_outcomes"]["items"][item_index].update(surprise=1),
                 lambda r: r["poc_outcomes"].update(poc_handoff={"path": "../x", "sha256": "0" * 64})):
        mutated = deepcopy(report)
        edit(mutated)
        broken.append(mutated)
    for document in broken:
        assert list(validator.iter_errors(document)) and closed.errors("final-report-v4", document)


def test_a_report_in_the_previous_shape_is_explicitly_unsupported(mixed) -> None:
    from copy import deepcopy

    from appsec_review.jobs.job_final_report_publication.render import render_markdown

    report = deepcopy(unit_json(mixed, "report.assemble", "final-report.json", REPORT))
    report["poc_outcomes"] = {"status": "available", "reason": "an earlier report",
                              "items": [{"finding_package_id": "finding-" + "1" * 64, "status": "compile_verified",
                                         "result_id": None}]}
    report["provenance"].pop("poc_handoff")
    assert SchemaSet(ROOT / "docs" / "schemas" / "final-report").errors("final-report-v4", report)


def test_the_default_package_view_is_built_from_the_accepted_review_and_unresolved_identities_are_named(chain) -> None:
    """Without the stub view the job builds the real labelled view; the fixture package has no entry point or call
    path, so none of the basis identities resolve and the candidate is insufficient_evidence, not a guess."""
    a = chain.findings[0]["claim_id"]
    chain.prepare([chain.candidate(0)])
    chain.run_poc(Writer({}), view_factory=None)
    row = chain.rows()[a]
    assert row["status"] == "insufficient_evidence" and "identity" in row["reason"] and row["files"] is None
    assert chain.built["executor"].calls == []
