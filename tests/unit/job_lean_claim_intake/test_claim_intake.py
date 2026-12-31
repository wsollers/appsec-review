"""Every finding a run is given becomes one claim about its source, or a listed exclusion."""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import replace
from functools import cached_property
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs.artifacts import LEAN_SNAPSHOT_INVENTORY, REVIEW_INDEX_MANIFEST
from appsec_review.jobs.job_lean_claim_intake.current_code import CommitBasis, established_commit
from appsec_review.lean.claim_intake_settings import LeanClaimIntakeSettings
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.identity import FileRef
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.model import ModelManifest
from appsec_review.review.issue_stream import Rating
from tests.issue_stream_support import EXPLOITED, claim_id, claim_ids, gate_record
from tests.unit.lean_determination.examples import sha
from tests.unit.lean_determination.runs import Decided, Run, make_run, no_contract

from .review import COMMIT, PARSE, READ, SERVE, SOURCE, Checkout, Review, code, compiled, finding, listed, published, scan

IDLE = code("serve", "return n;")
OTHER = "d" * 40


def proposed(name: str, state: str = "supported") -> dict[str, Any]:
    return {"kind": "claim_proposed", "subject_id": name, "body": {"claim": {
        "claim_id": name, "state": state, "statement": f"{name} overreads.", "security_predicate": "memory_corruption",
        "weakness_cwe": "CWE-125", "preconditions": [], "affected_entities": []}}}


def binding(**changes: Any) -> dict[str, Any]:
    return {"schema": "appsec-review/source-history-binding/1", "source": {"root": "."}, "submodule_paths": [],
            "binding": "exact", "matched_count": 3, "divergent_paths": [], "untracked_paths": [],
            "snapshot_commit": COMMIT, "tree_entry_count": 4, **changes}


def test_every_record_is_a_claim_or_a_listed_exclusion(review: Review) -> None:
    unreadable = {"finding_id": "V-3", "title": "No statement"}
    alerts = scan(3, 23)
    alerts["runs"][0]["results"][1]["kind"] = "pass"
    construct = {"kind": "relation_added", "subject_id": "relation-1", "body": {"relation": {
        "claim_id": "claim-1", "kind": "supports", "predicate": "affected_construct",
        "locator": "src/packet.cpp:13-13"}}}
    found = review.run(review.checkout(), lists=[review.supply("list.json", listed(
        finding(), finding("V-2", 23, "serve"), finding("V-2", 3, "read_u16"), unreadable))],
        sarif=[{**review.supply("scan.sarif", alerts), "source_id": "codeql"}],
        ledger=[proposed("claim-1"), proposed("claim-2", "contradicted"), construct], run_states=["supported"])
    assert {row["source_id"]: (row["records"], row["new"], row["excluded"]) for row in found.document["sources"]} == {
        "supplied": (4, 3, 1), "codeql": (2, 1, 1), "review-run": (2, 1, 1)}
    assert {(row.source_id, row.source_finding_id, row.reason.value) for row in found.claims.excluded} == {
        ("supplied", "V-3", "unreadable"), ("codeql", "runs[0].results[1]", "not_a_finding"),
        ("review-run", "claim-2", "state_not_eligible")}
    assert {"V-1", "V-2", "V-2.again-2", "claim-1"} < set(found.origins) and len(found.origins) == 5
    assert found.status["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert any("1 records could not be read" in row for row in found.gaps)
    assert all(row["compiled_in"] == ["release"] for row in found.document["claims"])


def test_a_finding_outside_the_filtered_stream_is_a_listed_exclusion(review: Review) -> None:
    names = ("goes_on", "known_exploited", "never_rated", "rated_low")
    found = review.run(review.checkout(), ledger=[proposed(claim_id(name)) for name in names], gate=[
        gate_record("goes_on"), gate_record("known_exploited", rating=EXPLOITED),
        gate_record("never_rated", rating=Rating(None, None)),
        gate_record("rated_low", rating=Rating("low", "low"))])
    assert sorted(row.source_finding_id for row in found.claims.claims) == claim_ids(names[:2])
    assert sorted(row.source_finding_id for row in found.claims.excluded) == claim_ids(names[2:])


def test_a_scan_needs_no_review_index(review: Review) -> None:
    found = review.run(review.checkout(), review_index=False,
                       sarif=[{**review.supply("scan.sarif", scan(13)), "source_id": "codeql"}])
    assert found.status["terminal_status"].startswith("SUCCEEDED")
    assert [row.source_id for row in found.claims.claims] == ["codeql"]


def test_the_findings_of_a_run_need_its_review_index(review: Review) -> None:
    with pytest.raises(ValueError, match="job_review_data_indexing:index_manifest"):
        review.run(review.checkout(), review_index=False, ledger=[proposed("a")])


def test_claims_are_made_again_when_an_input_appears_or_changes(review: Review) -> None:
    target, scans = review.checkout(), [{**review.supply("scan.sarif", scan(13)), "source_id": "codeql"}]
    index = (REVIEW_INDEX_MANIFEST, "retrieval-manifest.json", b"{ }")
    for present in (False, True):
        found = review.run(target, review_index=present, sarif=scans)
        assert review.out_of_date(found, target) == ()
        review.republish(found, *index)
        assert review.out_of_date(found, target) == ("upstream job_review_data_indexing current attempt changed",)
    review.republish(found, LEAN_SNAPSHOT_INVENTORY, "part-0/snapshot-inventory.json",
                     json.dumps(published(target)).encode())
    assert "upstream job_lean_model_generation current attempt changed" in review.out_of_date(found, target)


def test_answers_in_a_labelled_list_never_reach_the_output(review: Review) -> None:
    labelled = listed(finding(verdict="LABEL-real", expected={"outcome": "LABEL-confirmed"}), answer_key=["LABEL-1"])
    found = review.run(review.checkout(), lists=[review.supply("list.json", labelled)])
    assert "LABEL" not in found.published and set(found.origins) == {"V-1"}
    assert found.document["sources"][0]["ignored_fields"] == ["answer_key", "expected", "verdict"]
    assert found.gaps == ("3 fields outside the list contract were not read",)


@pytest.mark.parametrize(("stated", "known", "expected", "is_here"), [
    (COMMIT, COMMIT, "this_commit", True), (OTHER, COMMIT, "another_commit", False),
    (None, COMMIT, "not_stated", True), (COMMIT, None, "not_comparable", False),
], ids=["same", "other", "unstated", "unknown"])
def test_a_scan_is_bound_to_the_commit_it_names(review: Review, stated: str | None, known: str | None, expected: str,
                                                is_here: bool) -> None:
    target = review.checkout(commit=known)
    found = review.run(target, record={} if known is None else None,
                       sarif=[{**review.supply("scan.sarif", scan(13, commit=stated)), "source_id": "codeql"}])
    row, = found.claims.claims
    assert found.document["sources"][0]["scanned_commit"] == expected
    assert row.snapshot is not None and row.snapshot.same_source(target.snapshot) is is_here
    assert found.row(row.claim_id)["compiled_in"] == (["release"] if is_here else [])
    assert any("names no commit" in gap for gap in found.gaps) is (stated is None)
    assert any("about another source state" in gap for gap in found.gaps) is not is_here


def test_claims_carry_both_identities_of_the_source(review: Review) -> None:
    """A list names the commit and the review names the tree. Only the run can say they are one source."""
    target = review.checkout()
    found = review.run(target, lists=[review.supply("list.json", listed(finding()))])
    assert found.claim("V-1").snapshot == target.snapshot
    assert (target.snapshot.git_sha, found.document["commit"]["basis"]) == (COMMIT, "target_acquisition")
    review.history = [binding()]
    found = review.run(target, record={}, lists=[review.supply("list.json", listed(finding()))])
    assert found.claim("V-1").snapshot == target.snapshot and found.document["commit"] == {
        "basis": "source_history", "detail": None, "files_matched": 3, "files_in_commit": 4}


@pytest.mark.parametrize(("history", "reason"), [
    ([], "neither"), ([binding(), binding()], "2 source histories"),
    ([binding(source={"root": "vendor"})], "only part"), ([binding(submodule_paths=["lib"])], "submodules"),
    ([binding(binding="divergent", divergent_paths=["a", "b"], untracked_paths=["c"])], "3 files differ"),
    ([binding(matched_count=0)], "not its commit"),
], ids=["none", "several", "partial", "submodules", "divergent", "nothing-compared"])
def test_a_commit_is_not_taken_on_trust(history: list[Mapping[str, Any]], reason: str) -> None:
    acquisition = {"schema": "appsec-review/target-acquisition/1", "tree_matches": False,
                   "identity": {"kind": "git", "commit": OTHER}}
    found = established_commit({"fingerprint": {"acquisition": acquisition}}, history)
    assert found.commit is None and found.basis is CommitBasis.NOT_ESTABLISHED and reason in (found.detail or "")


def first_round(review: Review) -> tuple[Claim, dict[str, str], dict[str, str]]:
    """The claim about ``parse``, the list that reported it and the round that decided it."""
    supplied = review.supply("list.json", listed(finding()))
    target = review.checkout()
    row = review.run(target, lists=[supplied]).claim("V-1")
    return row, supplied, review.decide(target, [row])


@pytest.mark.parametrize(("text", "others", "status", "definitions"), [
    (SOURCE, {}, "present", None),
    (READ + SERVE + PARSE, {}, "present", None),
    (READ + code("parse", "return read_u16(p, n);", "n--;") + SERVE, {}, "present", None),
    (READ + IDLE, {}, "removed", 0),
    (READ + "#if 0\n" + PARSE + "#endif\n" + IDLE, {}, "removed", 1),
    (READ + IDLE, {"src/unused.cpp": PARSE}, "removed", 1),
], ids=["same", "moved", "edited", "deleted", "excluded", "not-compiled"])
def test_an_earlier_claim_is_followed_to_the_new_code(
        review: Review, text: str, others: Mapping[str, str], status: str, definitions: int | None) -> None:
    before, _, saved = first_round(review)
    found = review.run(review.checkout(text, others=others, commit=OTHER), rounds=[saved])
    row = found.row("V-1")
    assert found.origins == {"V-1": "carried"} and found.claim("V-1").statement == before.statement
    assert (row["followed"]["status"], row["definitions_in_source"]) == (status, definitions)
    assert any("may still be in the source" in gap for gap in found.gaps) is bool(definitions)
    assert [item["before"]["id"] for item in found.document["source_searches"]] == (
        ["inventory-state-1"] if status == "removed" else [])


def test_moved_and_edited_code_reported_again_keeps_both_claims(review: Review) -> None:
    _, _, saved = first_round(review)
    helper = code("parse_body", "return read_u16(p, n);", "n--;")
    target = review.checkout(READ + helper + code("serve", "return parse_body(p, n);"), commit=OTHER)
    again = listed(finding("V-9", 13, "parse_body"), commit=OTHER)
    found = review.run(target, lists=[review.supply("again.json", again)], rounds=[saved])
    assert found.origins == {"V-9": "new", "V-1": "carried"} and found.row("V-9")["may_repeat"] == ["V-1"]
    assert any("may repeat an earlier claim" in gap for gap in found.gaps)


def test_the_claim_set_settles_when_nothing_changes(review: Review) -> None:
    supplied = [review.supply("list.json", listed(finding(), finding("V-2", 400, "missing")))]
    target, saved, seen = review.checkout(), [], []
    for number in range(3):
        found = review.run(target, lists=supplied, rounds=saved)
        saved = [review.decide(replace(target, name=f"round-{number}"), found.claims.claims)]
        seen.append((found.claims.identity_sha256, set(found.origins.values()), set(found.origins)))
    assert [row[1] for row in seen] == [{"new"}, {"continued"}, {"continued"}]
    assert seen[1] == seen[2] and seen[0][2] == seen[1][2] == {"V-1", "V-2"}


def test_a_missing_inventory_is_a_gap(review: Review) -> None:
    found = review.run(review.checkout(), inventories=[], lists=[review.supply("list.json", listed(finding()))])
    assert found.row("V-1")["compiled_in"] == [] and found.document["inventories"] == []
    assert found.gaps == ("no function inventory was published, so claims were not matched to compiled code",)


def test_an_earlier_round_of_something_else_is_refused(review: Review) -> None:
    _, supplied, saved = first_round(review)
    target = review.checkout()

    def refused(message: str, **options: Any) -> None:
        with pytest.raises(RuntimeError, match=message):
            review.run(target, **{"lists": [supplied], "rounds": [saved], **options})

    refused("configured for other is about component packet", rounds=[{**saved, "contract_id": "other"}])
    refused("must be outside the target", rounds=[{**saved, "path": str(target.root.relative_to(review.root))}])
    refused("bundle.json was changed", rounds=[{**saved, "sha256": sha("another round")}])


class DebugBuild(Checkout):
    @cached_property
    def graph(self) -> CallGraph:
        return CallGraph(replace(super().graph.inventory, build_profile="debug"))

    @cached_property
    def contract(self) -> ComponentContract:
        return replace(super().contract, build_profile="debug")

    @cached_property
    def manifest(self) -> ModelManifest:
        made = super().manifest
        return replace(made, build=replace(made.build, profile="debug"))


@pytest.mark.parametrize("measured", [(), ("debug",)], ids=["no-build", "another-build"])
@pytest.mark.parametrize("again", [False, True], ids=["only-earlier", "reported-again"])
def test_a_round_whose_build_was_not_measured_keeps_its_claims(
        review: Review, measured: tuple[str, ...], again: bool) -> None:
    before, supplied, saved = first_round(review)
    target = review.checkout(READ + SERVE + PARSE, commit=OTHER)
    found = review.run(target, inventories=[published(target, build_profile=name) for name in measured],
                       lists=[supplied] if again else [], rounds=[saved])
    assert "V-1" in found.origins and found.row("V-1")["followed"]["status"] == "unknown"
    assert found.claim("V-1").statement == before.statement and found.row("V-1")["compiled_in"] == []
    assert ("the earlier claims of contract packet were not followed to this source: the run has no function "
            "inventory of build profile release") in found.gaps


def test_one_build_that_was_not_measured_does_not_stop_the_other_rounds(review: Review) -> None:
    target = review.checkout()
    rows = {row.claim_id: row for row in review.run(target, lists=[review.supply("list.json", listed(
        finding(), finding("V-2", 23, "serve")))]).claims.claims}
    debug = DebugBuild("debug", target.functions, component="serving", root=target.root)
    saved = [review.decide(target, [rows["V-1"]]), review.decide(debug, [rows["V-2"]])]
    found = review.run(review.checkout(READ + SERVE + PARSE, commit=OTHER), rounds=saved)
    assert {name: found.row(name)["followed"]["status"] for name in ("V-1", "V-2")} == {
        "V-1": "present", "V-2": "unknown"}
    assert [row for row in found.gaps if "were not followed" in row] == [
        "the earlier claims of contract serving were not followed to this source: the run has no function "
        "inventory of build profile debug"]


def first_run(review: Review, *covered: str) -> tuple[Run, dict[str, Any]]:
    """A saved run about parse, serve and a script, and the settings that continue from it."""
    script = finding("V-3", 3, "main")
    script["locations"][0]["path"] = "deploy/run.py"
    target = review.checkout(others={"deploy/run.py": "import os\n\nos.system(name)\n"})
    claims = review.run(target, lists=[review.supply("list.json", listed(
        finding(), finding("V-2", 23, "serve"), script))]).claims.claims
    rows = {row.claim_id: no_contract(row) for row in claims}
    decided = (Decided(target, tuple(rows[name] for name in covered)),) if covered else ()
    run = make_run(target, claims, decided, tuple(row for name, row in rows.items() if name not in covered))
    rounds, record = review.save_run(run)
    return run, {"rounds": rounds, "previous_run": record}


@pytest.mark.parametrize("covered", [(), ("V-1",)], ids=["no-contract", "one-contract"])
def test_claims_without_a_contract_reach_the_next_run(review: Review, covered: tuple[str, ...]) -> None:
    before, settings = first_run(review, *covered)
    found = review.run(review.checkout(READ + PARSE, others={"deploy/run.py": "import os\n"}, commit=OTHER), **settings)
    assert found.origins == {"V-1": "carried", "V-2": "carried", "V-3": "carried"}
    assert found.document["previous_run"] == {"id": before.saved.record.run_id, "sha256": before.saved.ref.sha256}
    assert {name: found.row(name)["followed"]["status"] for name in ("V-1", "V-2", "V-3")} == {
        "V-1": "present", "V-2": "removed", "V-3": "unknown"}
    assert found.claim("V-3").locations == before.saved.claims.claims[2].locations


def test_a_continued_claim_shows_what_the_review_decided_this_time(review: Review) -> None:
    construct = {"kind": "relation_added", "subject_id": "relation-1", "body": {"relation": {
        "claim_id": "claim-1", "kind": "supports", "predicate": "affected_construct",
        "locator": "src/packet.cpp:13-13"}}}
    target = review.checkout()
    claims = review.run(target, ledger=[proposed("claim-1"), construct]).claims.claims
    rounds, record = review.save_run(make_run(target, claims, (), tuple(map(no_contract, claims))))
    found = review.run(target, ledger=[proposed("claim-1", "contradicted"), construct], rounds=rounds, previous_run=record)
    assert found.origins == {"claim-1": "continued"} and found.claim("claim-1").upstream_state == "supported"
    assert found.row("claim-1")["reported"]["upstream_state"] == "contradicted"


def test_a_setting_may_name_the_saved_file_instead_of_its_folder(review: Review) -> None:
    before, settings = first_run(review, "V-1")
    found = review.run(
        review.checkout(), rounds=[{**row, "path": f"{row['path']}/bundle.json"} for row in settings["rounds"]],
        previous_run={**settings["previous_run"], "path": f"{settings['previous_run']['path']}/run.json"})
    assert found.origins == dict.fromkeys(("V-1", "V-2", "V-3"), "carried")
    assert found.document["previous_run"]["sha256"] == before.saved.ref.sha256


def test_a_round_without_the_rest_of_its_run_is_refused(review: Review) -> None:
    _, settings = first_run(review, "V-1")
    target = review.checkout()
    with pytest.raises(RuntimeError, match="only some claims"):
        review.run(target, rounds=settings["rounds"])
    with pytest.raises(RuntimeError, match="is missing"):
        review.run(target, previous_run=settings["previous_run"])


def test_an_inventory_of_other_code_is_refused(review: Review) -> None:
    target, other = review.checkout(), review.checkout(SOURCE.replace("n++", "n--"), commit=OTHER)
    supplied = [review.supply("list.json", listed(finding()))]
    with pytest.raises(RuntimeError, match=f"inventory is of demo {OTHER}"):
        review.run(target, inventories=[published(other)], lists=supplied)
    with pytest.raises(RuntimeError, match="made from different text"):
        review.run(target, inventories=[published(replace(other, commit=COMMIT))], lists=supplied)
    with pytest.raises(RuntimeError, match="same build profile"):
        review.run(target, inventories=[published(target), published(target)], lists=supplied)


@pytest.mark.parametrize(("change", "message"), [
    ({"lists": [{"path": "list.json", "sha256": sha("other")}]}, "configured SHA-256"),
    ({"lists": [{"path": "targets/state-1/demo/src/packet.cpp", "sha256": sha(SOURCE)}]}, "outside the target"),
    ({"lists": []}, "no source of findings"), ({"enabled": False}, "disabled"),
], ids=["changed-file", "from-target", "nothing-configured", "disabled"])
def test_a_run_that_cannot_be_trusted_stops(review: Review, change: dict[str, Any], message: str) -> None:
    supplied = review.supply("list.json", listed(finding()))
    with pytest.raises((RuntimeError, ValueError), match=message):
        review.run(review.checkout(), **{"lists": [supplied], **change})


def test_a_target_that_changed_during_the_run_is_refused(review: Review) -> None:
    target = review.checkout()
    with pytest.raises(RuntimeError, match="changed"):
        review.run(target, lists=[review.supply("list.json", listed(finding()))],
                   before=lambda: (target.root / "src/packet.cpp").write_text("int x;\n"))


def test_code_that_the_build_generated_is_checked_against_its_published_text(review: Review) -> None:
    path, text = "build/codec.cpp", code("encode", "return parse(p, n);")
    target = review.checkout()
    made = replace(target, functions=(*target.functions, *(replace(row, source_path=path) for row in compiled(text))),
                   build_wrote=(FileRef(path, sha(text)),))
    lists = [review.supply("list.json", listed(finding()))]

    assert review.run(made, lists=lists, build_wrote={path: text}).gaps == ()
    for wrote in ({}, {path: text + "\n"}):
        with pytest.raises(Exception, match="1 generated files of .* are missing or have another text"):
            review.run(made, lists=lists, build_wrote=wrote)


def test_a_list_about_another_target_is_refused(review: Review) -> None:
    elsewhere = listed(target="other")
    elsewhere["snapshots"][0]["target"] = "other"
    with pytest.raises(RuntimeError, match="about target other"):
        review.run(review.checkout(), lists=[review.supply("list.json", elsewhere)])


@pytest.mark.parametrize(("change", "message"), [
    ({"previous_rounds": []}, "exactly these settings"), ({"enabled": 1}, "true or false"),
    ({"run_findings": False, "run_states": ["confirmed"]}, "no effect"),
    ({"lists": [{"path": "../list.json", "sha256": sha("a")}]}, "inside the repository"),
    ({"lists": [{"path": "list.json", "sha256": "A" * 64}]}, "SHA-256"),
    ({"sarif": [{"path": "scan.sarif", "sha256": sha("a")}]}, "requires path, sha256, source_id"),
], ids=["unknown", "flag", "states", "path", "digest", "sarif"])
def test_wrong_settings_are_refused(change: dict[str, Any], message: str) -> None:
    settings = {"enabled": True, "run_findings": True, "run_states": [], "lists": [], "sarif": []}
    assert LeanClaimIntakeSettings.from_mapping(settings).enabled
    with pytest.raises(ValueError, match=message):
        LeanClaimIntakeSettings.from_mapping({**settings, **change})
