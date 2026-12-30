from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace

import pytest

from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.jobs.job_inference_security_review.bounded_publication import publish_club
from appsec_review.jobs.job_inference_security_review.teams import PackageWork
from appsec_review.observability.findings import bounded_club as reader
from appsec_review.review.bounded_club import ClubNomination, ClubQuestion, ClubRegister
from appsec_review.review.identity import sha256_hex
from appsec_review.review.models import IntegrityError, Lane
from appsec_review.review.package_view import PackageView
from appsec_review.review.scope import SourceFile
from appsec_review.storage.atomic import protected_json


def setup_review(root, *, shown=True):
    run = root.name
    manifest, snapshot = "0" * 64, "1" * 64
    op = "asr:symbol:" + "2" * 64
    source = SourceFile("receipt.py", "asr:source_file:" + "3" * 64, "python")
    scanner = "asr:tool_observation:" + "4" * 64
    entities = [op, source.identity, scanner]
    question = ClubQuestion("utc", op, "Does the writer store UTC?", "source_only", "lead/" + scanner,
                            "time conversion", "preserves the local offset", "receipt owner", (scanner,), True)
    owner = replace(question, question_id="offset-test", predicate="Does the test assert the offset?", approved=False)
    nominations = (ClubNomination("scan", "scanner", "clock", (scanner,), "linked", "format", "utc"),
                   ClubNomination("spec", "derived", "contract-review", (source.identity, op),
                                  "linked", "requirement and implementation comparison", "utc"),
                   ClubNomination("ask", "owner", "owner", (), "linked", "verify test intent", "offset-test"))
    register = ClubRegister(snapshot, "approval1", "owner", 2, (question, owner), nominations)
    doc = {"scope": {"partition_key": question.partition_key, "source_ids": [source.identity]},
           "retrieval": {"entity_ids": entities}, "run_id": run, "target_snapshot": snapshot,
           "package_id": "package1", "manifest_sha256": manifest, "lead_menu": [{"observation_id": scanner}]}
    work = PackageWork("package1", Lane.LEAD, "5" * 64, doc, (0, "package1"), "6" * 64, tuple(entities), None)
    view = PackageView({"source": [{"ref": scanner, "label": "S1", "path": source.path, "lines": "1-1",
                                     "text": ["1| timestamp = clock.utc()"], "file_sha256": "7" * 64}]
                        if shown else [], "leads": ["scanner narrative not approved for worker"]},
                       {"S1": scanner}, {}, frozenset({source.path}), (scanner,), frozenset(entities))
    scope = SimpleNamespace(run_root=root, run_id=run, target_snapshot=snapshot, manifest_sha256=manifest,
                            source_for=lambda path: source if path == source.path else None)
    ctx = SimpleNamespace(core=SimpleNamespace(manifest_sha256=manifest), attempt_id="attempt_0001",
                          package_view=lambda _: view, resolves=lambda ref: ref in entities,
                          budget=SimpleNamespace(reserve=lambda lane: True),
                          semaphore=SimpleNamespace(acquire=lambda lane, wait_seconds: nullcontext()))
    return dict(scope=scope, ctx=ctx, register=register, works=[work], ledger_head="8" * 64, claim_states={},
                root=root / "data/jobs/job_inference_security_review/attempts/attempt_0001/artifacts/bounded-club")


def test_duplicate_nominations_one_bounded_comparison_and_human_referral(tmp_path, monkeypatch):
    args = setup_review(tmp_path)
    calls = []

    def compare(ctx, work, q, evidence):
        calls.append(q.question_id)
        assert set(evidence) == set(q.evidence_ids)
        assert list(evidence.values())[0]["spans"] == [{
            "path": "receipt.py", "lines": "1-1", "file_sha256": "7" * 64, "text": ["1| timestamp = clock.utc()"]}]
        answer = {"disposition": "mismatch_supported", "citations": [
            {"evidence_id": q.evidence_ids[0], "span": 0, "line": 1, "quote": "timestamp = clock.utc()"}],
            "countercitations": []}
        call = {"run_id": tmp_path.name, "job_id": "job_inference_security_review", "attempt_id": ctx.attempt_id,
                "step_id": "publication", "task_id": "compare_approved_questions", "execution_id": "execution",
                "invocation_id": "invocation", "request_sha256": "1" * 64, "response_sha256": sha256_hex(answer),
                "guidance_sha256": "3" * 64, "dispatched": True}
        call_path = tmp_path / "call.json"
        protected_json(call_path, call)
        return {"execution": "valid_final", "answer": answer,
                "guidance_bundle_sha256": call["guidance_sha256"], "receipt": {
                    **artifact_ref(tmp_path, call_path), **{key: call[key] for key in
                    ("execution_id", "invocation_id", "request_sha256", "response_sha256")}, "transport_invoked": True}}

    report_ref, counts, members = publish_club(**args, compare=compare)
    assert calls == ["utc"]
    assert (counts["nominations"], counts["questions"], counts["decided"]) == (3, 2, 1)
    assert counts["origins"] == {"scanner": 1, "derived": 1, "owner": 1}
    assert counts["pre_dispatch_reasons"] == {"owner_not_approved": 1}
    assert len(members) == 7
    published = tmp_path / "review.json"
    scope = args["scope"]
    protected_json(published, {"run_id": scope.run_id, "accepted_manifest_sha256": scope.manifest_sha256,
                               "ledger_head_sha256": args["ledger_head"], "bounded_club_report": report_ref})
    accepted = {"outputs": {"publication.publish_handoff": {"artifact": artifact_ref(tmp_path, published)}},
                "job_id": "job_inference_security_review", "run_id": scope.run_id, "attempt_id": "attempt_0001",
                "target_snapshot": scope.target_snapshot, "artifacts": members, "resolving_paths": {
                    "attempt": "data/jobs/job_inference_security_review/attempts/attempt_0001"}}
    monkeypatch.setattr(reader, "accepted_handoff", lambda root, job: SimpleNamespace(handoff=accepted))
    handoff = reader.inspect(tmp_path, "utc")
    assert handoff["outcome"]["referral"]["status"] == "awaiting_human_review"
    assert handoff["outcome"]["referral"]["nomination_ids"] == ["scan", "spec"]
    assert handoff["outcome"]["referral"]["existing_claim"] is None
    assert "quote" not in handoff["outcome"]["comparison"]["answer"]["citations"][0]
    (args["root"] / "outcome-1.json").write_text("{}")
    with pytest.raises(IntegrityError, match="changed"):
        reader.inspect(tmp_path, "utc")


def test_granted_but_not_shown_and_stale_approval_do_not_dispatch(tmp_path):
    args = setup_review(tmp_path, shown=False)

    def forbidden(*_):
        pytest.fail("an incomplete or unapproved question reached a reviewer")

    with pytest.raises(IntegrityError, match="snapshot"):
        publish_club(**{**args, "register": replace(args["register"], target_snapshot="another")}, compare=forbidden)
    ref, counts, _ = publish_club(**args, compare=forbidden)
    report = read_bound_json(tmp_path, ref)
    card = read_bound_json(tmp_path, report["records"][0]["card"])
    outcome = read_bound_json(tmp_path, report["records"][0]["outcome"])
    inventory = card["package_binding"]["evidence"]
    assert list(inventory.values()) == [{"in_package_grant": True, "state": "not_in_disclosed_source_view",
                                          "spans": []}]
    assert outcome["comparison"]["answer"] is None and outcome["referral"] is None
    assert outcome["unanswered_fact"] == {"fact": "time conversion", "supplier": "receipt owner"}
    assert counts["execution"] == {"not_dispatched": 2} and counts["decided"] == 0


def test_second_answers_replace_the_first_results_of_their_questions(tmp_path):
    args, order = setup_review(tmp_path), []
    first, second = args["register"].questions
    args["register"] = replace(args["register"], questions=(first, replace(first, question_id="offset-test")))
    empty = {"execution": "not_dispatched", "answer": None, "receipt": None}

    def compare(_ctx, _work, question, _evidence):
        order.append(question.question_id)
        return {**empty, "reason": "first"}

    def ask_again():
        order.append("again")
        return {"offset-test": {**empty, "reason": "second"}}

    ref, counts, _ = publish_club(**args, compare=compare, ask_again=ask_again)
    records = read_bound_json(tmp_path, ref)["records"]
    reasons = [read_bound_json(tmp_path, row["outcome"])["comparison"]["reason"] for row in records]
    assert order == ["utc", "offset-test", "again"] and reasons == ["first", "second"]
    assert counts["execution"] == {"not_dispatched": 2}


def test_failed_comparison_does_not_publish_or_silently_redispatch(tmp_path):
    args = setup_review(tmp_path)
    calls = []

    def fail(*_):
        calls.append(1)
        raise IntegrityError("invalid comparison receipt")

    with pytest.raises(IntegrityError, match="invalid comparison receipt"):
        publish_club(**args, compare=fail)
    assert (args["root"] / "card-1.json").is_file()
    assert not (args["root"] / "report.json").exists()
    with pytest.raises(FileExistsError):
        publish_club(**args, compare=fail)
    assert calls == [1]
