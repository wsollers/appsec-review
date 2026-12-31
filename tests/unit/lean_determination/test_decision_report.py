"""The page about a run's Lean decisions loses no finding and says what each decision means and rests on."""
from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import undecided
from appsec_review.lean.determination.claims import ExcludedRecord
from appsec_review.lean.determination.inventory import IncompleteUnit
from appsec_review.lean.determination.model import ReplacedCalls
from appsec_review.lean.determination.result import ProofPart
from appsec_review.lean.determination.source_lists import SourceList
from appsec_review.reporting.lean_marks import LeanMarks, LeanReportError, marked_view, notice_lines
from appsec_review.reporting.linked_page import render_html, render_markdown
from appsec_review.reporting.suite import lean_determination as data
from appsec_review.reporting.suite.lean_determination import Ground, LeanDecisions, make_marks
from appsec_review.reporting.suite.lean_determination_pages import TITLE, Places, decision_page
from tests.unit.job_lean_round_record.bench import Upstream, record

from .examples import Target, buffered, claim, confirmed, contradicting, describing, freeze, looked, refuted, searching, sha
from .published import full_run, run_before, small_run
from .runs import Decided, Run, make_run, no_contract
from .test_unchanging_members import SIZE


def decisions(run: Run) -> LeanDecisions:
    return LeanDecisions.of(run.saved, run.bundles)


def page(found: LeanDecisions) -> str:
    folders = {row.contract.id: f"../rounds/{row.contract.id}" for row in found.record.rounds}
    return render_markdown(decision_page(found, Places("../run", folders)))


def partly_compiled(missing: int) -> Run:
    """One undecided finding, in a build of four files."""
    target = Target(files=4, incomplete=tuple(IncompleteUnit(f"src/{at}.cpp", "no such header") for at in range(missing)))
    row = claim(target)
    result = undecided(row, V.UndecidedReason.CORRESPONDENCE_MISSING, "No comparison ran.", contract=target.contract.ref)
    return make_run(target, (row,), (Decided(target, (result,)),))


def section(text: str, title: str) -> str:
    """The part of the page under one heading of the second level."""
    start = re.search(rf"^## {title}", text, re.M)
    assert start, title
    return text[start.start():].split("\n## ")[0]


def count(text: str, name: str) -> str:
    row, = (line for line in section(text, "Summary").splitlines() if line.startswith("|") and name in line)
    return row.split("|")[2].strip()


def test_every_finding_has_one_entry_under_its_outcome() -> None:
    run = full_run()
    assert run.problems(run_before()) == ()
    found = decisions(run)
    text = page(found)
    for row in found.findings:
        assert text.count(f'<a id="{row.anchor}"></a>') == 1
    for title, ids in (("Refuted", ["V-1"]), ("Confirmed", ["V-2"]), ("Code removed", ["V-3"]),
                       ("Undecided", ["V-4", "V-5", "V-6", "V-7"])):
        part = section(text, rf"{title} \({len(ids)}\)")
        assert sorted(set(re.findall(r"`(V-\d)`", part))) == ids
        assert count(text, f"[{title}]") == str(len(ids))
    assert count(text, "**Findings**") == "7"


def test_a_lost_repeated_or_uncounted_finding_stops_the_report() -> None:
    run = full_run()
    packet, buffers = run.bundles
    with pytest.raises(LeanReportError, match="1 findings have no decision, the first is V-7"):
        LeanDecisions.of(run.saved, (packet, replace(buffers, results=())))
    with pytest.raises(LeanReportError, match="V-1 has two decisions"):
        LeanDecisions.of(run.saved, (packet, replace(buffers, results=(*buffers.results, packet.results[0]))))
    fewer = replace(run.saved, record=replace(run.saved.record, claim_count=6))
    with pytest.raises(LeanReportError, match="counted 6 findings"):
        LeanDecisions.of(fewer, run.bundles)
    source, = run.saved.claims.sources
    more = replace(run.saved, claims=replace(run.saved.claims, sources=(replace(source, records=8),)))
    with pytest.raises(LeanReportError, match="had 8 records, the report accounts for 7"):
        LeanDecisions.of(more, run.bundles)


def test_records_that_were_left_out_are_listed_and_counted_apart() -> None:
    run = small_run()
    source, = run.saved.claims.sources
    left = ExcludedRecord(source.source_id, "V-9", V.ExclusionReason.NOT_A_FINDING, "It is a note.")
    claims = replace(run.saved.claims, sources=(replace(source, records=3),), excluded=(left,))
    text = page(LeanDecisions.of(replace(run.saved, claims=claims), run.bundles))
    assert (count(text, "Records read"), count(text, "Left out"), count(text, "**Findings**")) == ("3", "1", "2")
    assert "| `V-9` | not a finding | It is a note. |" in section(text, "Left out")


def test_a_refutation_shows_its_statement_and_each_kind_of_support() -> None:
    found = decisions(full_run())
    text = section(page(found), "Refuted")
    assert "**Decision:** See the evidence." in text
    assert "For every allowed input, parse (src/packet.cpp:11-20) returns normally" in text
    assert "Rests on 1 assumption about the target that an agent judged and nothing proved." in text
    basis = text.split("**What it rests on**")[1].split("<details>")[0]
    assert "- **Proved:** the statement itself, and 3 proofs" in basis
    assert "- **Judged by an agent and not proved:** 1 assumption about the target.\n  - `caller-length`" in basis
    assert "- **Libraries and third-party code, assumed to work as documented:** 3 assumptions." in basis
    for assumption in ("`buffer-count`", "`external:png_read`", "`external:uncompress`", "`external:mystery`"):
        assert assumption in text.split("<summary>All 7 assumptions</summary>")[1]
    assert "A buffer never counts more than four packets. From contract `buffers`." in text
    assert "<summary>The statement in Lean</summary>" in text


def test_what_a_search_of_the_programs_confirmed_is_shown_apart_from_what_an_agent_judged() -> None:
    target = Target(**searching(("server", ())))
    row = claim(target)
    frozen = freeze(target, row)
    run = make_run(target, (row,), (Decided(target, (refuted(target, row, frozen),), (frozen,)),), ())
    basis = section(page(decisions(run)), "Refuted").split("**What it rests on**")[1].split("<details>")[0]
    assert "- **Confirmed by a search of every program and of what it links:** 1 assumption.\n  - `limit:libc/no-hook`" in basis
    assert "`limit:libc/no-hook`" not in basis.split("**Judged by an agent and not proved:**")[1].split("\n- ")[0]


@pytest.mark.parametrize("changes, expected", [
    ({}, "40 recorded real calls agreed with it."),
    ({"undecided": 3}, "40 recorded real calls agreed with it, and 3 could not be decided."),
    ({"unchecked": ("throws",)},
     "40 recorded real calls agreed with it. None of these calls could contradict `throws`."),
    ({"unchecked": None}, "40 recorded real calls agreed with it. "
                          "Not recorded: which of its clauses these calls could not contradict."),
], ids=["all fit", "some unclear", "a clause not checked", "unknown what was not checked"])
def test_a_refutation_shows_what_real_calls_said_about_a_description(changes: dict[str, Any], expected: str) -> None:
    target = Target(**describing("parse"), recorded=(("parse", changes),))
    row = claim(target)
    frozen = freeze(target, row)
    run = make_run(target, (row,), (Decided(target, (refuted(target, row, frozen),), (frozen,)),), ())
    line, = (line for line in page(decisions(run)).splitlines() if "real call" in line)
    assert f"`external:recv`: recv returns. {expected} |" in line


@pytest.mark.parametrize("case, expected", [
    ("n = 1", "Not settled: calls of parse broke an earlier text of external:recv"),
    (None, "It broke an earlier text, and its input was too long to be kept"),
], ids=["not judged again", "input not kept"])
def test_a_decision_shows_a_call_that_broke_an_earlier_text(case: str | None, expected: str) -> None:
    name, wrong = contradicting("parse")
    wrong["contradictions"] = (replace(wrong["contradictions"][0], case=case),)
    usual = describing("parse")
    before = Target(name="one", recorded=((name, wrong),), **usual)
    target = before.changed("two", recorded=(), facts=(replace(usual["facts"][0], lean_expr="returns; changes arg1"),))
    row = claim(target)
    frozen = freeze(target, row)
    run = make_run(target, (row,), (Decided(target, (refuted(target, row, frozen),), (frozen,)),), ())
    assert expected in page(decisions(run))


def test_a_refutation_shows_what_its_comparisons_never_saw() -> None:
    target = Target(**describing("parse"))
    record = target.compared.correspondences["parse"]
    calls = ReplacedCalls("recv", "external:recv", 0, 9, untried=("creates", "throws"))
    target = replace(target, kept=(replace(record, tested=replace(record.tested, replaced=(calls,))),))
    row = claim(target)
    frozen = freeze(target, row)
    run = make_run(target, (row,), (Decided(target, (refuted(target, row, frozen),), (frozen,)),), ())
    line, = (line for line in page(decisions(run)).splitlines() if "real call" in line)
    assert "Not seen in the comparisons: creates (compared: parse); throws (compared: parse). |" in line


@pytest.mark.parametrize("names", [("AppsecReviewProof",), ("AppsecReviewProof.Decode", "AppsecReviewProof.Main")])
def test_a_refutation_links_every_module_of_its_proof(names: tuple[str, ...]) -> None:
    target = Target()
    row = claim(target)
    frozen = freeze(target, row)
    result = refuted(target, row, frozen)
    assert result.proof is not None
    proof = replace(result.proof, modules=tuple(ProofPart(name, sha(name)) for name in names))
    run = make_run(target, (row,), (Decided(target, (replace(result, proof=proof),), (frozen,)),), ())
    text = section(page(decisions(run)), "Refuted")
    for name in names:
        label = f"proof module {name}" if len(names) > 1 else "proof source"
        assert text.count(f"[{label}](../rounds/packet/sources/{sha(name)})") == 1


ERROR = V.StandingAssumption.NO_EARLIER_MEMORY_ERROR.text
V2 = data.anchor_of("V-2")
TAKEN_FOR_GRANTED = "Of these, taking for granted that no memory error happened earlier"


def with_second(run: Run, **changes: Any) -> Run:
    """``full_run()`` with a changed confirmation of ``V-2``."""
    packet, *others = run.bundles
    results = tuple(replace(row, **{name: change(getattr(row, name)) for name, change in changes.items()})
                    if row.claim.id == "V-2" else row for row in packet.results)
    return replace(run, bundles=(replace(packet, results=results), *others))


@pytest.mark.parametrize(("project", "expected"), [
    ("game", "Build `release` of the project in `game`."), (".", "Build `release` of the project in the top folder."),
    (None, "Build `release`."),
], ids=["inner", "top", "unknown"])
def test_a_confirmed_finding_names_the_project_it_is_about(project: str | None, expected: str) -> None:
    run = with_second(full_run(), build=lambda build: replace(build, build_profile="release", project=project))
    assert expected in section(page(decisions(run)), "Confirmed")


def test_a_refutation_with_a_proof_about_an_object_says_what_that_takes_for_granted() -> None:
    text = page(decisions(full_run()))
    basis = section(text, "Refuted").split("**What it rests on**")[1].split("<details>")[0]
    assert f"and checked by nobody:** {ERROR}\n" in basis
    assert (f"  - Confirmed memory error in the same program (`server`): [V-2](#{V2}) (out of bounds read). "
            "Whether that can happen before the code of this finding runs was not examined. It does not change "
            "the decision.") in basis
    assert (text.count(ERROR), count(text, TAKEN_FOR_GRANTED)) == (1, "1")
    limits = section(text, "Refuted").split("**What it rests on**")[0]
    assert "memory error" not in limits and "V-2" not in limits


@pytest.mark.parametrize(("target", "expected"), [(looked(buffered(SIZE)), 1), (looked(buffered()), 0)],
                         ids=["left-out", "nothing-left-out"])
def test_functions_that_needed_no_proof_are_named_with_what_that_assumes(target: Target, expected: int) -> None:
    row = claim(target)
    proposition = freeze(target, row)
    text = section(page(decisions(make_run(target, (row,), (
        Decided(target, (refuted(target, row, proposition),), (proposition,)),)))), "Refuted")
    basis, rest = text.split("**What it rests on**")[1].split("<details>", 1)
    said = "1 function of the objects' classes that the contract does not mention cannot change"
    assumed = "**Assumed:** functions outside the build change only what a hand-written rule"
    assert (basis.count(said), basis.count(assumed)) == (expected, expected)
    assert (rest.count("| `buffer-count` | `net::Buffer::size` | the hand-written library rules |"),
            rest.count(assumed)) == (expected, expected)


def test_an_answer_is_shown_with_the_source_it_did_not_get_to_see() -> None:
    found = decisions(full_run())
    row = found.findings[0]
    first, second, *others = row.checks
    assert first.record is not None
    strict = SourceList.of(V.SourceListKind.CAN_CALL, ["outer (src/a.c:9)"])
    helper = SourceList.of(V.SourceListKind.IS_CALLED, ["helper (src/a.c:20)"])
    open_one = replace(first, use=replace(first.use, answer=V.CheckAnswer.CANNOT_TELL, missing=(strict,)), record=replace(
        first.record, answer=V.CheckAnswer.CANNOT_TELL, said=V.CheckAnswer.YES, lists=(strict,)))
    yes = replace(second, use=replace(second.use, missing=(helper,)))
    text = page(replace(found, findings=(replace(row, checks=(open_one, yes, *others)), *found.findings[1:])))
    assert text.count("It said yes, which does not count") == 1
    assert text.count("Not shown to it: code that can call the function: outer (src/a.c:9).") == 1
    assert text.count("Not shown to it: functions that shown code calls: helper (src/a.c:20).") == 1
    assert "Not shown to it" not in page(found)


@pytest.mark.parametrize(("passes_on", "why"), [
    (V.CheckAnswer.YES, "it also said that a direct caller hands on something"),
    (None, "it did not rule out that a direct caller hands on something")])
def test_a_yes_lost_because_of_the_direct_callers_says_so(passes_on: V.CheckAnswer | None, why: str) -> None:
    found = decisions(full_run())
    row = found.findings[0]
    item = next(item for item in row.checks if item.use.subject is V.CheckSubject.ASSUMPTION)
    assert item.record is not None
    further_up = SourceList.of(V.SourceListKind.CALLS_CALLER, ["outer (src/a.c:9)"])
    changes: dict[str, Any] = {"answer": V.CheckAnswer.CANNOT_TELL, "passes_on": passes_on}
    lost = replace(item, use=replace(item.use, missing=(further_up,), **changes), record=replace(
        item.record, said=V.CheckAnswer.YES, lists=(further_up,), **changes))
    text = page(replace(found, findings=(replace(row, checks=(lost,)), *found.findings[1:])))
    assert text.count(f"which does not count, because {why}") == 1


def test_a_refutation_without_a_proof_about_an_object_takes_nothing_for_granted() -> None:
    target = Target()
    first, second = claim(target), claim(target, claim_id="V-2", title="Read past the end of a short reply")
    one, two = freeze(target, first), freeze(target, second)
    text = page(decisions(make_run(target, (first, second), (Decided(target, (
        refuted(target, first, one), confirmed(target, second, two)), (one, two)),), ())))
    assert ERROR not in text and "Confirmed memory error" not in text
    assert count(text, TAKEN_FOR_GRANTED) == "0"


@pytest.mark.parametrize(("programs", "kind", "expected"), [
    (("server",), V.ModelErrorKind.INVALID_FREE, f"in the same program (`server`): [V-2](#{V2}) (invalid free)"),
    ((), V.ModelErrorKind.INVALID_FREE, "where the records do not say whether it is the same program: "
                                        f"[V-2](#{V2}) (invalid free)."),
    (("client",), V.ModelErrorKind.INVALID_FREE, None),
    (("server",), V.ModelErrorKind.SIGNED_OVERFLOW, None),
    (("server",), None, None),
], ids=("same", "unknown", "other", "arithmetic", "property"))
def test_only_confirmed_memory_errors_that_can_be_in_the_same_program_are_named(
        programs: tuple[str, ...], kind: V.ModelErrorKind | None, expected: str | None) -> None:
    run = with_second(full_run(), build=lambda build: replace(build, programs=programs),
                      counterexample=lambda shown: replace(shown, model_error=kind))
    text = section(page(decisions(run)), "Refuted")
    assert ERROR in text
    assert ("Confirmed memory error" in text) == (expected is not None)
    assert expected is None or f"Confirmed memory error {expected}" in text


def test_a_finding_that_is_not_real_only_because_its_input_never_arrives_says_so() -> None:
    target = Target()
    first, second = claim(target), claim(target, claim_id="V-2")
    left_out, usual = freeze(target, first, disputed=("caller-length",)), freeze(target, second)
    run = make_run(target, (first, second), (Decided(target, (
        refuted(target, first, left_out), refuted(target, second, usual)), (left_out, usual)),), ())
    found = decisions(run)
    text = page(found)
    limit = "The code may well fail on the reported input. An agent judged that this input never arrives."
    assert (count(text, "[Refuted]"), count(text, "only because the reported input never arrives")) == ("2", "1")
    part = section(text, "Refuted")
    assert part.count(limit) == part.count("**The reported input:**") == 1
    line, = (row for row in part.splitlines() if row.startswith("- `caller-length`: ") and "Is this true?" in row)
    assert line.count("[Yes](../rounds/packet/documents/") == 2
    assert "The source shows that the reported input never arrives because of: `caller-length`" in part
    marks = make_marks(found, {"one": ["V-1"], "two": ["V-2"]}, {}, move_refuted=False)
    assert limit in marks.mark("one").text and limit not in marks.mark("two").text


def test_code_in_the_repository_of_the_target_is_a_library_only_if_the_contract_says_so() -> None:
    run = full_run()
    packet, buffers = run.bundles

    def grounds(bundle: Any) -> dict[str, Ground]:
        refuted, = LeanDecisions.of(run.saved, (bundle, buffers)).with_outcome(V.Outcome.REFUTED)
        return {row.use.assumption_id: row.ground for row in refuted.reliances if row.contract_id is None}

    assert grounds(packet)["external:png_read"] is Ground.LIBRARY
    own = replace(packet, contract=replace(packet.contract, bundled=()))
    assert grounds(own)["external:png_read"] is Ground.DESCRIBED
    assert grounds(own)["external:uncompress"] is Ground.LIBRARY


def test_undecided_findings_are_grouped_by_reason_and_the_reason_is_said_once() -> None:
    text = page(decisions(full_run()))
    table = section(text, "Why findings are undecided")
    assert re.findall(r"\(`(\w+)`\) \| (\d)", table) == [
        ("no_component_contract", "2"), ("correspondence_missing", "1"), ("tool_failure", "1")]
    part = section(text, "Undecided")
    assert part.count("No contract covers its code.") == 1
    assert "does not make the finding less likely to be real" in text


def test_every_outcome_says_when_the_source_version_was_not_confirmed() -> None:
    run = full_run()
    remark = "**Source version not confirmed:**"
    text = page(decisions(run))
    assert remark not in text and count(text, "another version of the source") == "0"
    unsure = tuple(row.with_gaps(V.ClaimGap.SOURCE_VERSION_NOT_CONFIRMED) if row.claim_id != "V-7" else row
                   for row in run.saved.claims.claims)
    text = page(LeanDecisions.of(replace(run.saved, claims=replace(run.saved.claims, claims=unsure)), run.bundles))
    assert [section(text, rf"{title} \(").count(remark) for title in (
        "Refuted", "Confirmed", "Code removed", "Undecided")] == [1, 1, 1, 3]
    assert count(text, "another version of the source") == "6"


def test_removed_code_is_not_called_a_false_positive() -> None:
    text = page(decisions(full_run()))
    assert "That does not make them false positives" in section(text, "Code removed")
    assert "false positive" not in text.replace("That does not make them false positives", "")
    assert count(text, "[Refuted]") == "1"


def test_an_incomplete_run_says_so_before_anything_else() -> None:
    whole, part = page(decisions(small_run())), page(decisions(full_run()))
    assert "This run is incomplete" not in whole
    top = part.split("\n## ")[0]
    assert "This run is incomplete" in top
    assert "`job_lean_correspondence` ended as COMPLETED WITH GAPS with 1 gap" in top
    assert "1 finding undecided for the reason [A tool failed]" in top


def test_a_job_without_a_status_may_never_have_run_unless_it_left_gaps() -> None:
    run = full_run()
    correspondence, _ = run.saved.record.jobs
    off = replace(correspondence, job_id="job_lean_fact_proof", status=None, gaps=())
    jobs = (replace(correspondence, status=None), off)
    text = page(LeanDecisions.of(replace(run.saved, record=replace(run.saved.record, jobs=jobs)), run.bundles))
    top, ended = text.split("\n## ")[0], section(text, "How the run ended")
    assert "`job_lean_correspondence` did not finish and left 1 gap." in top
    assert "`job_lean_fact_proof` did not run or did not finish." in top
    assert "| `job_lean_correspondence` | did not finish |" in ended
    assert "| `job_lean_fact_proof` | did not run or did not finish |" in ended


@pytest.mark.parametrize(("missing", "means"), [
    (1, ". No finding of this build can be refuted while a file is missing."),
    (3, ", so the Lean run says little about the findings of this build.")], ids=["one", "most"])
def test_files_that_did_not_compile_are_named_as_a_cause(missing: int, means: str) -> None:
    found = decisions(partly_compiled(missing))
    text, said = page(found), f"{missing} of 4 files of build profile release did not compile{means}"
    assert found.missing_files == (said,)
    record = f"[{missing}](../run/documents/{found.inventories['release'].sha256}.json)"
    assert f"| `release` | 4 | {record} |" in section(text, "Summary")
    assert "did not compile" in section(text, "Why findings are undecided")
    assert (said in text.split("\n## ")[0]) is not found.record.complete
    marks = make_marks(found, {}, {}, False)
    assert LeanMarks.from_json(marks.as_json()) == marks and marks.notice(())[0] == said


def test_a_build_without_missing_files_is_no_cause() -> None:
    found = decisions(partly_compiled(0))
    text = page(found)
    assert "| `release` | 4 | 0 |" in section(text, "Summary")
    assert "did not compile" not in text.replace("Did not compile", "") and found.missing_files == ()


def test_a_record_without_numbers_of_files_says_nothing_about_them() -> None:
    text = page(decisions(small_run()))
    assert "Files that could be read" not in text and "did not compile" not in text


def test_the_words_never_make_an_agent_a_reviewer() -> None:
    text = page(decisions(full_run()))
    assert not re.search(r"approved|reviewed|verified", text, re.I)
    top = text.split("\n## Summary")[0]
    assert "**Confirmed**: the failure was reproduced" in top
    assert "**Refuted**: Lean checked a proof" in top and "model generated from the compiled code" in top
    assert "no person checked it" in top


@pytest.mark.parametrize("reason", list(V.UndecidedReason), ids=str)
def test_every_undecided_reason_is_explained(reason: V.UndecidedReason) -> None:
    text = data.REASONS[reason]
    assert text.label and text.meaning.endswith(".")


def test_a_reason_without_an_explanation_still_appears(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(data, "REASONS", {})
    assert "### Tool failure (1)" in page(decisions(full_run()))


def test_text_of_the_target_cannot_add_markup() -> None:
    target = Target()
    row = claim(target, title="<script>alert(1)</script> | [x](http://evil.example) `a`",
                statement="</details><img src=x onerror=alert(1)>")
    found = decisions(make_run(target, (row,), (), (no_contract(row),)))
    text = page(found)
    html = render_html(decision_page(found, Places("../run", {})), TITLE)
    assert "<script>alert" not in html + text and "<img" not in html + text
    assert "](http://evil.example)" not in text.replace("\\]", "") and 'href="http' not in html


def test_a_record_that_the_round_record_job_wrote(tmp_path: Path) -> None:
    target = Target()
    first, second, third = claim(target), claim(target, claim_id="V-2"), claim(target, claim_id="V-3")
    statement = freeze(target, first)
    later = undecided(second, V.UndecidedReason.CORRESPONDENCE_MISSING, "No comparison ran.",
                      contract=target.contract.ref)
    saved = record(tmp_path, Upstream(
        target, (first, second, third), contracts=(target,), propositions=(statement,),
        unfrozen=(later, no_contract(third)),
        results=(confirmed(target, first, statement), later, no_contract(third))))
    found = LeanDecisions.of(saved.run, saved.rounds)
    assert found.outcomes == {V.Outcome.CONFIRMED: 1, V.Outcome.UNDECIDED: 2}
    assert count(page(found), "[Confirmed]") == "1"


def test_a_finding_of_the_review_is_refuted_only_if_every_claim_made_from_it_is() -> None:
    found = decisions(full_run())
    marks = make_marks(found, {"one": ["V-1"], "mixed": ["V-1", "V-6"], "gone": ["V-3"]}, {"left": "duplicate record"},
                       move_refuted=True)
    assert {name: marks.mark(name).refuted for name in ("one", "mixed", "gone", "left", "never-given")} == {
        "one": True, "mixed": False, "gone": False, "left": False, "never-given": False}
    assert marks.mark("mixed").label == "Refuted / Undecided"
    assert marks.mark("gone").text == "Code removed. This does not say that the finding was wrong."
    assert "duplicate record" in marks.mark("left").text
    assert "not given to the Lean jobs" in marks.mark("never-given").text
    assert any("did not finish" in line for line in marks.notice(["one"]))


def test_a_contradiction_needs_a_clear_answer_from_both_sides() -> None:
    marks = make_marks(decisions(full_run()), {
        "clear": ["V-1"], "mixed": ["V-1", "V-6"], "unsure": ["V-1"], "held": ["V-1"], "agreed": ["V-2"],
        "wrong": ["V-2"], "rejected too": ["V-1"], "gone": ["V-3"]}, {}, False, {"wrong", "rejected too", "gone"})
    report = {"findings": [{"id": name, "state": "confirmed"} for name in ("mixed", "agreed", "clear")],
              "backlog": [{"id": "unsure", "state": "supported"}], "withheld": [{"id": "held", "state": "confirmed"}]}
    view = marked_view(report, LeanMarks.from_json(marks.as_json()), "id", "state", ("findings", "backlog"), ("withheld",))
    assert notice_lines(view, {"held": "F01", "clear": "F02"})[0] == (
        "The review and Lean contradict each other on 3 findings. Confirmed by the review and refuted by Lean: F01, "
        "F02. Rejected by the review and confirmed by Lean: V-2. This report does not list rejected findings. The "
        "details of the Lean run do.")
    view = marked_view({"findings": report["backlog"]}, make_marks(decisions(full_run()), {"unsure": ["V-1"]}, {}, False),
                       "id", "state", ("findings",))
    assert notice_lines(view)[0] == "The review and Lean contradict each other on no finding."


def test_two_contracts_keep_their_own_numbers() -> None:
    target = Target()
    first, second = claim(target), claim(target, claim_id="V-2")
    statement = freeze(target, first)
    run = make_run(target, (first, second), (Decided(target, (confirmed(target, first, statement),), (statement,)),),
                   (no_contract(second),))
    rows = [line for line in section(page(decisions(run)), "Summary").splitlines() if line.startswith(("| `packet`", "| None"))]
    assert [row.split("|")[2:7] for row in rows] == [[" 1 ", " 1 ", " 0 ", " 0 ", " 0 "], [" 1 ", " 0 ", " 0 ", " 1 ", " 0 "]]
