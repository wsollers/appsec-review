"""What the checker is shown: enough source to decide, and nothing that hints at an answer."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path

from appsec_review.jobs.job_lean_statement_check.questions import questions_about
from appsec_review.jobs.job_lean_statement_check.sources import for_assumption
from appsec_review.lean.determination import dependencies
from appsec_review.lean.determination.component import ElsewhereRow
from appsec_review.lean.determination.identity import Dependency, lines_sha256
from appsec_review.lean.determination.proposition import Property
from appsec_review.lean.determination.vocabulary import (
    AssumptionKind, CheckSubject, DependencyKind, Guarantor, HarnessEngine, PropertyTemplate,
)
from tests.unit.job_lean_statement_check.scene import SOURCE, buffer_target, code, code_of, finding, target
from tests.unit.lean_determination.examples import freeze, harness, searching
from tests.unit.lean_determination.scenes import left_open


def test_a_statement_is_shown_with_its_function_and_what_that_calls(tmp_path: Path) -> None:
    claim = finding()
    found = questions_about(code(tmp_path), {claim.claim_id: claim}, [freeze(target(), claim)])
    (statement,) = (row.request for row in found.tasks if row.subject is CheckSubject.LEAN_STATEMENT)
    text = "\n".join(row.text for row in statement.excerpts)
    assert "int parse(" in text and "int read_u16(" in text and "kHeader = 2" in text
    assert "int serve(" not in text and "int unrelated(" not in text
    assert found.unasked == ()


def test_an_assumption_about_callers_is_shown_with_callers_outside_the_contract(tmp_path: Path) -> None:
    claim = finding()
    found = questions_about(code(tmp_path), {claim.claim_id: claim}, [freeze(target(), claim)])
    (assumption,) = (row.request for row in found.tasks if row.subject is CheckSubject.ASSUMPTION)
    assert target().contract.function("serve") is None
    assert "return parse(packet, size);" in "\n".join(row.text for row in assumption.excerpts)


def test_no_request_says_where_the_finding_came_from(tmp_path: Path) -> None:
    claim = finding(source_id="upstream-tool")
    frozen = freeze(target(), claim)
    found = questions_about(code(tmp_path), {claim.claim_id: claim}, [frozen], [harness(claim)])
    said = json.dumps([row.request.to_dict() for row in found.tasks])
    hidden = (claim.claim_id, claim.source_finding_id, claim.source_id, claim.source_kind.value,
              frozen.proposition_id, frozen.mapping.rationale, str(tmp_path))
    assert [text for text in hidden if text in said] == []
    assert claim.title in said


def test_an_assumption_that_two_findings_share_is_asked_about_once(tmp_path: Path) -> None:
    claims = {row.claim_id: row for row in (finding(1), finding(2, title="Another read past the end"))}
    found = questions_about(code(tmp_path), claims, [freeze(target(), row) for row in claims.values()])
    assert sorted(row.subject.value for row in found.tasks) == [
        "assumption", "assumption_kind", "lean_statement", "lean_statement"]


def test_source_that_does_not_fit_is_named_as_left_out(tmp_path: Path) -> None:
    claim = finding()
    found = questions_about(code(tmp_path, limit=130), {claim.claim_id: claim}, [freeze(target(), claim)])
    (statement,) = (row.request for row in found.tasks if row.subject is CheckSubject.LEAN_STATEMENT)
    assert "int parse(" in statement.excerpts[0].text
    assert any("read_u16" in note and "did not fit" in note for note in statement.omitted)


def test_a_statement_is_not_asked_about_with_other_source_than_it_was_made_from(tmp_path: Path) -> None:
    claim = finding()
    changed = SOURCE.replace("length < 1", "length < 2")
    found = questions_about(code(tmp_path, text=changed), {claim.claim_id: claim}, [freeze(target(), claim)])
    assert found.tasks == ()
    assert [(row.subject, "not the file" in row.reason) for row in found.unasked] == [
        (f"proposition:{claim.claim_id}", True)]


def test_a_harness_is_asked_about_as_a_whole_and_for_each_condition(tmp_path: Path) -> None:
    claim = finding()
    found = questions_about(code(tmp_path), {claim.claim_id: claim}, [], [harness(claim)])
    assert [row.subject for row in found.tasks] == [
        CheckSubject.HARNESS, CheckSubject.HARNESS_CONDITION, CheckSubject.HARNESS_CONDITION,
        CheckSubject.HARNESS_LIMITS]
    assert "return parse(packet, size);" in "\n".join(row.text for row in found.tasks[0].request.excerpts)


def test_an_entry_that_something_calls_is_asked_about_once_with_all_that_can_reach_it(tmp_path: Path) -> None:
    claims = {row.claim_id: row for row in (finding(1), finding(2, title="Another read past the end"))}
    scene = target(("parse",))
    found = questions_about(code(tmp_path, called=("parse",)), claims, [
        freeze(scene, row, function_id="read_u16") for row in claims.values()])
    (limits,) = (row for row in found.tasks if row.subject is CheckSubject.INPUT_LIMITS)
    shown = "\n".join(row.text for row in limits.request.excerpts)
    assert limits.subject_id == "parse" and limits.request.finding is None
    assert "return parse(packet, size);" in shown and "int read_u16(" in shown and "int unrelated(" not in shown


def test_an_entry_that_nothing_is_known_to_call_is_not_asked_about(tmp_path: Path) -> None:
    claim = finding()
    found = questions_about(code(tmp_path), {claim.claim_id: claim}, [freeze(target(), claim)])
    assert CheckSubject.INPUT_LIMITS not in {row.subject for row in found.tasks}
    assert found.unasked == ()


def test_a_native_test_is_asked_about_its_limits_and_its_starting_state(tmp_path: Path) -> None:
    claim = finding()
    reading = harness(claim, engine=HarnessEngine.NATIVE, setup=("The parser was reset first.",))
    found = questions_about(code(tmp_path), {claim.claim_id: claim}, [], [reading])
    assert [row.subject for row in found.tasks] == [
        CheckSubject.HARNESS, CheckSubject.HARNESS_LIMITS, CheckSubject.HARNESS_SETUP]


def test_the_model_is_told_when_the_statement_accepts_an_exception(tmp_path: Path) -> None:
    """A finding about the exception itself is only caught here, because the statement is true of it."""
    claim = finding(cwe="CWE-190", hint=None, title="One bad packet stops the service",
                    statement="A short packet makes parse unwind out of the request loop.")
    frozen = freeze(target(), claim, property=Property(
        PropertyTemplate.POSTCONDITION, ensures="result.toNat = n.toNat", may_throw=True))
    (statement,) = (row for row in questions_about(code(tmp_path), {claim.claim_id: claim}, [frozen]).tasks
                    if row.subject is CheckSubject.LEAN_STATEMENT)
    assert any(row.startswith("- Any exception that leaves the function is accepted")
               for row in statement.request.reading)


def test_everything_a_decision_waits_for_is_asked(tmp_path: Path) -> None:
    """What only a fact's proof rests on is part of it: here the function ``abort`` that ``add`` can reach."""
    scene, claim = buffer_target(generated=(("buffer_add", left_open("abort", None, ends=True)),)), finding()
    frozen = freeze(scene, claim)
    found = questions_about(code_of(scene, tmp_path), {claim.claim_id: claim}, [frozen])
    awaited = dependencies.questions(claim, frozen, scene.state)
    assert {(row.subject, row.subject_sha256) for row in found.tasks} == {(kind, digest) for kind, _, digest in awaited}
    assert len(found.tasks) == len(awaited) and found.unasked == ()
    assert "library:abort" not in frozen.assumption_ids
    assert [(row.subject.value, row.subject_id) for row in found.tasks[1:]] == [
        ("assumption", "buffer-count"), ("assumption", "caller-length"), ("assumption", "library:abort"),
        ("assumption_kind", "caller-length")]


def test_the_model_is_told_which_facts_to_take_as_given(tmp_path: Path) -> None:
    scene, claim = buffer_target(), finding()
    found = questions_about(code_of(scene, tmp_path), {claim.claim_id: claim}, [freeze(scene, claim)])
    (kind,) = (row.request for row in found.tasks if row.subject is CheckSubject.ASSUMPTION_KIND)
    said = json.dumps(kind.to_dict())
    assert scene.assumption.statement in said and scene.facts[0].statement in said
    assert kind.finding is None


def test_a_fact_is_shown_with_the_functions_it_lists_and_others_that_could_break_it(tmp_path: Path) -> None:
    scene, claim = buffer_target(), finding()
    found = questions_about(code_of(scene, tmp_path), {claim.claim_id: claim}, [freeze(scene, claim)])
    (fact,) = (row.request for row in found.tasks if row.subject_id == "buffer-count")
    shown = "\n".join(row.text for row in fact.excerpts)
    for part in ("Buffer::Buffer()", "Buffer::add()", "Buffer::~Buffer()", "int parse(", "Buffer::drop()", "void fill("):
        assert part in shown
    assert "int unrelated(" not in shown


def test_a_function_that_may_be_handed_the_object_is_shown(tmp_path: Path) -> None:
    scene, claim = buffer_target(), finding()
    scene = replace(scene, functions=tuple(
        replace(row, callees=(*row.callees, "unrelated")) if row.linkage_name == "fill" else row for row in scene.functions))
    found = questions_about(code_of(scene, tmp_path), {claim.claim_id: claim}, [freeze(scene, claim)])
    (fact,) = (row.request for row in found.tasks if row.subject_id == "buffer-count")
    assert "int unrelated(" in "\n".join(row.text for row in fact.excerpts)


def test_calls_further_down_are_shown_a_step_at_a_time_and_counted_when_they_do_not_fit(tmp_path: Path) -> None:
    about = replace(target().assumption, assumption_id="external:serve", kind=AssumptionKind.LIBRARY_BEHAVIOR,
                    guarantor=Guarantor.LIBRARY,
                    describes=(Dependency(DependencyKind.LIBRARY, "serve", "0" * 64),))
    excerpts, omitted, _ = for_assumption(code(tmp_path, limit=240), about)
    shown = "\n".join(row.text for row in excerpts)
    assert "int serve(" in shown and "int parse(" in shown and "int read_u16(" not in shown
    assert "1 of the functions that are called only further down did not fit." in omitted


def test_memory_that_a_call_changes_elsewhere_is_shown_with_the_functions_that_do_it(tmp_path: Path) -> None:
    about = replace(target().assumption, assumption_id="log-lines", kind=AssumptionKind.LIBRARY_BEHAVIOR, lean_expr=None,
                    guarantor=Guarantor.LIBRARY, elsewhere=(ElsewhereRow(("parse",), "changes p, 4", ("count",), ("read_u16",)),),
                    describes=(Dependency(DependencyKind.LIBRARY, "log", "0" * 64),))
    excerpts, _, _ = for_assumption(code(tmp_path), about)
    shown = "\n".join(row.text for row in excerpts)
    assert "int read_u16(" in shown and "int parse(" in shown
    assert "int unrelated(" not in shown


def test_a_library_function_that_the_build_compiles_is_shown_with_what_it_calls(tmp_path: Path) -> None:
    about = replace(target().assumption, assumption_id="external:serve", kind=AssumptionKind.LIBRARY_BEHAVIOR,
                    guarantor=Guarantor.LIBRARY,
                    describes=(Dependency(DependencyKind.LIBRARY, "serve", "0" * 64),))
    excerpts, _, _ = for_assumption(code(tmp_path), about)
    shown = "\n".join(row.text for row in excerpts)
    assert "int serve(" in shown and "int parse(" in shown and "int read_u16(" in shown
    assert "int unrelated(" not in shown


def test_an_assumption_that_names_no_code_is_asked_about_in_neither_way(tmp_path: Path) -> None:
    scene, claim = replace(target(), describes=None), finding()
    found = questions_about(code_of(scene, tmp_path, SOURCE), {claim.claim_id: claim}, [freeze(scene, claim)])
    assert [row.subject for row in found.tasks] == [CheckSubject.LEAN_STATEMENT]
    assert [(row.kind, row.subject) for row in found.unasked] == [
        (CheckSubject.ASSUMPTION, "caller-length"), (CheckSubject.ASSUMPTION_KIND, "caller-length")]


def test_what_a_search_of_the_programs_answers_is_not_asked_but_named_next_to_what_needs_it(tmp_path: Path) -> None:
    scene, claim = replace(target(), **searching(("server", ()))), finding()
    found = questions_about(code_of(scene, tmp_path, SOURCE), {claim.claim_id: claim}, [freeze(scene, claim)])
    asked = {row.subject_id: row.request for row in found.tasks if row.subject is CheckSubject.ASSUMPTION}
    assert "limit:libc/no-hook" not in {*asked, *(row.subject for row in found.unasked)}
    assert any("a search of every program decides whether it holds: The program sets no hook for recv." in line
               for line in asked["external:recv"].reading)


def test_the_model_is_told_when_the_statement_accepts_that_the_program_stops(tmp_path: Path) -> None:
    """Whether the named function really ends the whole program is only judged here."""
    scene = replace(target(), generated=(("read_u16", left_open("abort", None, ends=True)),))
    claim = finding()
    frozen = freeze(scene, claim, property=Property(PropertyTemplate.NO_UNDEFINED_BEHAVIOR, may_abort=True))
    (statement,) = (row for row in questions_about(code_of(scene, tmp_path, SOURCE), {claim.claim_id: claim},
                                                   [frozen]).tasks if row.subject is CheckSubject.LEAN_STATEMENT)
    assert any("THE PROGRAM MAY STOP" in row and "abort (called by read_u16)" in row
               for row in statement.request.reading)


def test_a_caller_that_passes_a_member_is_shown_with_the_size_of_that_member(tmp_path: Path) -> None:
    """``readable`` in Lean asks only about the whole allocation, so the agent has to see where the member ends."""
    for length in ("sizeof session->name", "sizeof *session"):
        text = ("struct Session { uint8_t name[8]; uint8_t key[16]; };\nint serve(const Session *session) {\n"
                f"    return parse(session->name, {length});\n}}\n")
        own = target()
        scene = replace(own, functions=tuple(
            row if row.linkage_name != "serve" else replace(
                row, source_path="src/session.cpp", start_line=2, end_line=4,
                source_text_sha256=lines_sha256(text.encode(), 2, 4)) for row in own.functions))
        code, claim = code_of(scene, tmp_path, SOURCE), finding()
        (tmp_path / "src/session.cpp").write_text(text)
        found = questions_about(code, {claim.claim_id: claim}, [freeze(scene, claim)])
        (duty,) = (row for row in found.tasks if row.subject is CheckSubject.ASSUMPTION)
        shown = "\n".join(row.text for row in duty.request.excerpts)
        assert f"parse(session->name, {length})" in shown and "uint8_t name[8]" in shown
