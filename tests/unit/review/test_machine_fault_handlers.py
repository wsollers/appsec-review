"""A fault of the machine is never read as "no source", "not found" or "not recorded" while a claim is reviewed."""
from collections.abc import Callable, Mapping
import errno
from pathlib import Path
import threading
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.graph import settings as graph_settings
from appsec_review.jobs.job_inference_security_review import evidence_fulfillment, teams
from appsec_review.machine_faults import MachineFault
from appsec_review.retrieval import EntityKind
from appsec_review.retrieval import core as retrieval_core
from appsec_review.retrieval.core import RetrievalGap
from appsec_review.review import cell_retrieval, cells, evidence, ledger, references, repeated_patterns, scope
from appsec_review.review.asked_source import reads_of
from appsec_review.review.lead_first_check_sources import AcceptedLookSources
from appsec_review.review.lead_triage_settings import FirstCheckSettings
from appsec_review.review.ledger import IntegrityError
from appsec_review.review.package_view import ViewLimits, _Builder

ROW = {"kind": "symbol", "name": "parse", "location": {"path": "a.c", "start_line": 1, "end_line": 2}}
LIMITS = SimpleNamespace(max_results=100)
SINK, SIGNAL, ARTIFACT = "asr:sink_site:x", "asr:review_signal:x", "asr:executable:x"
ADVISORY = {"kind": "finding_lead", "lead_family": "dependency_advisory", "lead_menu": []}
CALL = {"location": {"path": "a.c", "start_line": 1}, "payload": {"result": {"caller": {"symbol": "asr:symbol:x"}}}}


def raising(error: Exception) -> Callable[..., Any]:
    def fails(*_args: Any, **_options: Any) -> Any:
        raise error
    return fails


def core(**methods: Any) -> SimpleNamespace:
    return SimpleNamespace(**{"limits": LIMITS, "find": lambda **_query: {"results": []}, **methods})


def view(package: Mapping[str, Any], **methods: Any) -> _Builder:
    return _Builder({"kind": "finding_lead", "lead_menu": [], "neighborhood": {"function": None}, **package}, core(**methods),
                    ViewLimits(48 * 1024, 160, 6))


def lead_sources(**methods: Any) -> AcceptedLookSources:
    return AcceptedLookSources(core(**methods), settings=FirstCheckSettings(True), job_id="test")


def file_lines(error: Exception) -> Any:
    found = {"results": [{"identity": "asr:source_file:x"}]}
    return evidence._read_accepted_file_lines(core(find=lambda **_query: found, read_source_lines=raising(error)), "a.c")


def affected_paths(error: Exception, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(evidence, "_is_direct_eligible_graph_payload", lambda *_args: True)
    return evidence._caller_edge_bounds_callee_sink(
        core(find=raising(error)), parsed_kind=EntityKind.CALL_SITE, entity=CALL,
        claim=SimpleNamespace(affected_entities=(SINK,)))


def dissection(error: Exception, *, first: Exception | None = None) -> Any:
    errors = [first] if first else []

    def find(**_query: Any) -> Any:
        raise errors.pop() if errors else error
    builder = view({}, indexes=("build_security",), find=find)
    builder.locator_paths = {"src/a.c"}
    return builder.peelf_dissection_rows()


def stored_payload(error: Exception) -> Any:
    builder = view({**ADVISORY, "context": [{"id": SIGNAL, "kind": "review_signal"}]},
                   indexes={"inventory": [{}]}, _database=raising(error))
    return builder.sca_reachability_info()[0]


def call_site_file(error: Exception) -> Any:
    def find(**query: Any) -> Any:
        if query.get("kind") == "source_file":
            raise error
        return {"results": [{"payload": {"reachability": "reachable", "call_sites": [{"path": "src/a.c", "line": 3}]}}]}
    rows, *_ = view({**ADVISORY, "context": [{"id": SIGNAL, "kind": "review_signal"}]}, indexes=("source",),
                    find=find).sca_reachability_info()
    return "asr:source_file:" in repr(rows)


def routes(index: str, error: Exception) -> Any:
    builder = view({}, indexes=(index,), search=raising(error))
    return builder.contract_and_peer_rows([{"path": "src/a.py", "text": ['get("/api/v1/users")']}], allowed_refs=None)


def source_index(**methods: Any) -> Any:
    index = object.__new__(teams.ReviewContext)
    index.core, index._lock, index._locations = core(**methods), threading.Lock(), {}
    return index


def judge_requests(look: Callable[[Any], Any], error: Exception) -> Any:
    cell = SimpleNamespace(cell_id="cell-1", requests=[], record=SimpleNamespace(attempts=1),
                           outcome=SimpleNamespace(receipt_paths=("receipts/cell-1/receipt-1.json",)))
    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(Path, "read_text", raising(error))
        return look(SimpleNamespace(cell=cell, markers=("red",)))


def verifier_requests(error: Exception) -> Any:
    verifier = SimpleNamespace(cell_id="cell-1", requests=[], record=SimpleNamespace(attempts=1))
    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(Path, "read_text", raising(error))
        return teams._provisional_verifier_evidence(SimpleNamespace(receipts_root=Path("receipts")), verifier, "0" * 64)


def pattern_lines(error: Exception) -> Any:
    lines = repeated_patterns.accepted_source_lines(
        SimpleNamespace(manifest_path=SimpleNamespace(read_text=raising(error))), {"x": {"path": "a.c", "file_sha256": "0" * 64}})
    return lines(SimpleNamespace(observation_id="x"))


# What each place answers when the target's content is odd, by the place.
ANSWERS: dict[str, tuple[Callable[[Exception], Any], Any]] = {
    "evidence rows": (lambda error: evidence._read_rows(core(), raising(error)), None),
    "evidence file": (lambda error: evidence._read_accepted_file_lines(core(find=raising(error)), "a.c"), None),
    "evidence file lines": (file_lines, None),
    "evidence caller": (lambda error: evidence._single_call_site_masks_or_bounds_arg(
        core(find=raising(error)), CALL, callee_capacity=4, files={"a.c": ("f(x);",)}), False),
    "evidence handoff targets": (lambda error: evidence.resolve_handoff_target_entities(
        core(find=raising(error)), evidence_set={"asr:symbol:x"}), (frozenset({"asr:symbol:x"}), frozenset())),
    "lead source": (lambda error: lead_sources(read_source_lines=raising(error))._read("asr:x")[0], None),
    "view source": (lambda error: view({}, read_source_lines=raising(error)).source(SINK)[0], None),
    "view binary functions": (dissection, []),
    "view binary functions without indexes": (lambda error: dissection(error, first=TypeError("indexes")), []),
    "view binary scans": (lambda error: view({}, indexes=("observations",), find=raising(error))
                          .artifact_security_info()[0], {}),
    "view artifact": (lambda error: view({"scope": {"artifact_ids": [ARTIFACT]}}, indexes=("artifacts",), find=raising(error))
                      .artifact_security_info()[0].get(ARTIFACT, {}).get("nx"), None),
    "view stored signal": (stored_payload, []),
    "view signal": (lambda error: view({**ADVISORY, "context": [{"id": SIGNAL, "kind": "review_signal"}]},
                                       find=raising(error)).sca_reachability_info()[0], []),
    "view advisory": (lambda error: view({**ADVISORY, "lead_menu": [
        {"lead_family": "dependency_advisory", "rule_id": "CVE-2020-0001"}]},
        query_sca_reachability=raising(error)).sca_reachability_info()[0], []),
    "view file of a call": (call_site_file, False),
    "cell cursor": (lambda error: cells._cursor_after(core(find=raising(error)), "find", {"kind": "symbol"}, [{}], 1), None),
    "judge row": (lambda error: source_index(find=raising(error) if isinstance(error, ValueError) else lambda **_query: {"results": [ROW]},
                                             read_excerpt=raising(error)).describe("asr:symbol:x", 200), "symbol parse a.c:1-2"),
    "judge request": (lambda error: judge_requests(teams._judge_request_blind, error), (False, "judge_request_unverified")),
    "judge request before the end": (lambda error: judge_requests(teams._provisional_judge_blind, error), False),
    "judge sees a verifier request": (verifier_requests, (None, None)),
    "lines of a repeated pattern": (pattern_lines, None),
    "view documents of a route": (lambda error: routes("documents", error), []),
    "view code of a route": (lambda error: routes("source", error), []),
}
# These places read no file themselves: they see the error of the lookup that did.
LOOKUPS: dict[str, tuple[Callable[[Exception], Any], Any]] = {
    "evidence destination": (lambda error: evidence._sink_destination(core(trace=raising(error)), SINK), None),
    "lead lookups": (lambda error: lead_sources()._rows(raising(error)), ([], "the lookup is unavailable")),
    "view location": (lambda error: view({}, find=raising(error)).location(SINK), None),
    "view name": (lambda error: view({}, find=raising(error)).name(SINK), None),
    "judge row": (lambda error: source_index(find=raising(error)).describe("asr:symbol:x", 200),
                  "not resolvable in the accepted index"),
    "judge location": (lambda error: source_index(find=raising(error)).location("asr:symbol:x"), None),
    "neighbours": (lambda error: evidence_fulfillment._trace_neighbor_ids(core(trace=raising(error)), "asr:x", limit=5), []),
    "candidates of a path": (lambda error: evidence_fulfillment._lookup_index_candidates(
        core(find=raising(error)), line_refs=[("a.c", 1)], tokens=[]), []),
    "candidates of a name": (lambda error: evidence_fulfillment._lookup_index_candidates(
        core(find=raising(error)), line_refs=[], tokens=["parse"]), []),
}
CONTENT = [FileNotFoundError(errno.ENOENT, "no such file"), PermissionError(errno.EACCES, "refused"),
           OSError(errno.ENAMETOOLONG, "name too long")]


@pytest.mark.parametrize("place", ANSWERS)
def test_a_fault_of_the_machine_is_raised_where_odd_content_gets_an_answer(place):
    look, answer = ANSWERS[place]
    fault = OSError(errno.EMFILE, "too many open files")
    with pytest.raises(OSError) as raised:
        look(fault)
    assert raised.value is fault
    for error in CONTENT:
        assert look(error) == answer


@pytest.mark.parametrize("place", LOOKUPS)
def test_a_lookup_that_failed_through_the_machine_is_raised(place):
    look, answer = LOOKUPS[place]
    for error, raised in ((OSError(errno.EMFILE, "too many open files"), True), (CONTENT[0], False)):
        # The view and a lead's lookups answer a refused identity only. An unanswered lookup already went on to its caller.
        gap = (ValueError if place.startswith(("view", "lead", "judge")) else RetrievalGap)("the lookup failed")
        gap.__cause__ = error
        if raised:
            with pytest.raises(MachineFault, match="too many open files"):
                look(gap)
        else:
            assert look(gap) == answer


def test_the_files_of_affected_code_are_not_left_out_through_a_fault(monkeypatch):
    with pytest.raises(OSError, match="too many open files"):
        affected_paths(OSError(errno.EMFILE, "too many open files"), monkeypatch)
    assert affected_paths(CONTENT[0], monkeypatch) is False


def test_a_cell_is_not_told_that_a_lookup_was_unanswered_when_the_machine_failed():
    gap = RetrievalGap("the lookup failed")
    with pytest.raises(cell_retrieval._Unanswered):
        cell_retrieval._find_or_raise(core(find=raising(gap)), scanner_blind=False, capability=None)
    gap.__cause__ = OSError(errno.EMFILE, "too many open files")
    with pytest.raises(MachineFault, match="too many open files"):
        cell_retrieval._find_or_raise(core(find=raising(gap)), scanner_blind=False, capability=None)


@pytest.mark.parametrize("error", CONTENT, ids=repr)
def test_a_receipt_that_cannot_be_read_names_no_lines(monkeypatch, tmp_path, error):
    monkeypatch.setattr(Path, "read_text", raising(error))
    assert reads_of(SimpleNamespace(receipt_paths=(tmp_path / "receipt.json",))) == {}


def expand(error: Exception) -> Any:
    lookup = SimpleNamespace(tool="find", parameters={"limit": 5}, filter_sha256="f")
    return cells._expand(
        SimpleNamespace(view=None), SimpleNamespace(seen=set()),
        SimpleNamespace(max_depth=1, authorize=lambda *_args, **_options: lookup),
        core(find=raising(error)), SimpleNamespace(parameters={"ref": "asr:symbol:" + "0" * 64}))


def test_expanding_an_identity_does_not_skip_a_lookup_that_failed_through_the_machine():
    fault = OSError(errno.EMFILE, "too many open files")
    with pytest.raises(OSError) as raised:
        expand(fault)
    assert raised.value is fault
    gap = RetrievalGap("the lookup failed")
    assert {item["code"] for item in expand(gap)[1]} == {"tool_error:RetrievalGap"}
    gap.__cause__ = fault
    with pytest.raises(MachineFault, match="too many open files"):
        expand(gap)


@pytest.mark.parametrize("place", ["index", "ledger", "settings"])
def test_a_fault_in_what_the_run_accepted_can_be_tried_again(place, tmp_path, monkeypatch):
    """Changed content stops the review at once. A step that ran out of files gets its second try."""
    def look(error: Exception) -> None:
        with monkeypatch.context() as patched:
            if place == "index":
                patched.setattr(scope, "load_verified_manifest", raising(error))
                scope._verified(tmp_path, tmp_path / "accepted.json", "0" * 64)
            elif place == "ledger":
                patched.setattr(ledger.DiskRows, "raw", raising(error))
                ledger.LedgerEvents.raw(object.__new__(ledger.LedgerEvents), 0)
            else:
                patched.setattr(Path, "read_text", raising(error))
                folder = tmp_path / "data" / "configuration"
                folder.mkdir(parents=True, exist_ok=True)
                (folder / "manifest.json").write_bytes(b"{}")
                graph_settings.run_configuration(tmp_path)

    fault = OSError(errno.EMFILE, "too many open files")
    with pytest.raises(OSError) as raised:
        look(fault)
    assert raised.value is fault
    with pytest.raises((IntegrityError, graph_settings.RunConfigurationError)):
        look(CONTENT[1])


def test_the_reference_catalogue_is_not_called_unavailable_through_a_fault(tmp_path, monkeypatch):
    monkeypatch.setattr(retrieval_core, "resolve_accepted_manifest", raising(CONTENT[1]))
    assert references.accepted_feed_pins(tmp_path)[0] is None
    monkeypatch.setattr(retrieval_core, "resolve_accepted_manifest", raising(OSError(errno.EIO, "disk")))
    with pytest.raises(OSError, match="disk"):
        references.load_cwe_reference(tmp_path)


def test_a_ticket_that_could_not_be_given_back_is_not_left_behind(tmp_path, monkeypatch):
    spool = teams.AtomicMaildirSpool(tmp_path / "spool", fsync=False)
    ticket = spool.publish("analysis", {"kind": "reanalysis", "claim_id": "c1"}, priority=0)
    assert spool.claim_by_ref(ticket, worker_id="ended") is not None
    with monkeypatch.context() as patched:
        patched.setattr(teams.os, "replace", raising(OSError(errno.ENOSPC, "disk full")))
        with pytest.raises(OSError, match="disk full"):
            teams.requeue_orphaned_claimed_tickets(spool)
    assert teams.requeue_orphaned_claimed_tickets(spool) == 1
