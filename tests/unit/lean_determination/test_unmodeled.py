"""Claims about releasing, locks, waiting and cost, which a proof that nothing goes wrong does not answer."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import (
    check_determination,
    counterexample_matches,
    refutation_obstacles,
)
from appsec_review.lean.determination.claims import Alert, Claim
from appsec_review.lean.determination.failures import NOT_HONEST
from appsec_review.lean.determination.mapping import templates_for
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.render import NotRendered
from appsec_review.lean.determination.rules import CODEQL_RULES, CWE_HINTS
from appsec_review.lean.determination.unmodeled import may_wait, names_fault, never_ends, not_modeled
from tests.unit.lean_determination.examples import (
    Target,
    claim,
    closed,
    confirmed,
    freeze,
    lead,
    native,
    refuted,
)
from tests.unit.lean_determination.scenes import NO_UB, Scene
from tests.unit.lean_determination.test_acceptance import case, reopened
from tests.unit.lean_determination.test_mapping import refused

R, K = V.UndecidedReason, V.ModelErrorKind
NEEDS = ("plain(p, n.toNat)",)
RELEASE, OTHERS, COST = R.RELEASE_NOT_MODELED, R.CONCURRENCY_NOT_MODELED, R.COST_NOT_MODELED
ENDLESS = "A record of length zero makes the loop run forever."

# Whatever rule the claim has, these words say what it is about.
SAYS = {
    RELEASE: (
        "The buffer is never freed when parsing fails.",
        "parse does not release the buffer on the error path.",
        "The packet buffer isn't freed if the header is wrong.",
        "An early return leaks the packet buffer.",
        "Memory leak in the reader.",
        "Each bad packet leaks the parser object.",
        "The function returns without freeing the header.",
        "A failed handshake leaks a file descriptor.",
        "The error path leaks memory.",
        "The only pointer to the block is lost, so it loses the only pointer to the allocation.",
        "The reference count is not decremented after an error.",
        "free() is never called for the second buffer.",
        "The code forgets to deallocate the table.",
        "There is a missing call to free on this path.",
        "A socket leak on every failed login.",
        "On an exception the raw pointer is lost.",
        "Missing delete[] for the name buffer.",
        "The child process is never reaped.",
        "The error branch returns before fclose.",
        "Each rejected packet costs 2 KB that is not given back.",
    ),
    OTHERS: (
        "Two players can deadlock the server.",
        "The lock is taken twice on this path.",
        "The mutex is not released when parsing fails.",
        "An early return without unlocking the mutex.",
        "The lock is held for the whole transfer.",
        "The handler holds the mutex while it reads from the network.",
        "Both functions take the locks in a different order.",
        "The reader waits forever for data that never comes.",
        "A client that sends nothing blocks the server indefinitely.",
        "recv is called without a timeout.",
        "There is a race condition in the reader.",
        "Another thread can free the buffer while it is read.",
        "The list is changed without a lock.",
        "The counter is not thread-safe.",
        "The file is checked and then opened, a TOCTOU problem.",
        "The signal handler calls printf.",
        "The condition is never signalled after an error.",
        "The critical section covers the network send.",
        "The thread waits on a condition variable that nobody signals.",
        "The semaphore is never posted.",
        "accept() blocks the main loop.",
        "Holding m_Lock during sendto stalls the game tick.",
        "The lock is still held on the early return.",
    ),
    COST: (
        "Parsing takes quadratic time in the number of records.",
        "The worst case is O(n^2) comparisons.",
        "A long packet slows the server down.",
        "The parser takes too long on crafted input.",
        "The regular expression suffers from catastrophic backtracking.",
        "A crafted packet causes excessive CPU usage.",
        "The comparison is not constant-time.",
        "A timing side channel shows how much of the token was right.",
        "The queue grows without limit.",
        "Memory exhaustion through many small packets.",
        "Enough packets use up memory: out-of-memory.",
        "A crafted length uses up all file descriptors.",
        "The loop runs billions of iterations for one packet.",
        "An almost endless loop over the records.",
        "Disk space can be used up by the log.",
        "The cache is unbounded and grows with every request.",
        "Performance degrades with the packet size.",
        "An attacker can consume all worker connections.",
        "memcmp leaks how many bytes match through its timing.",
        "Response time reveals whether the user exists.",
        "The number of sessions is not limited.",
        "The infinite loop also makes the check take time that is quadratic, exponential in fact.",
    ),
}
# These words can mean something else, which a rule that names a failure settles.
COULD_SAY = {
    RELEASE: (
        "The file is never closed.",
        "The connection stays open after an error.",
        "The object is never deleted, so the memory stays allocated.",
        "Old sessions are never removed.",
        "The temp file isn't removed.",
    ),
    OTHERS: (),
    COST: (
        "A crafted packet makes the server hang.",
        "The service becomes unresponsive.",
        "The program freezes on this packet.",
        "The request times out.",
        "An unbounded loop over the records.",
    ),
}
# None of the words above describes these, so only the missing name of a fault keeps them from being answered.
UNUSUAL = (
    "Heap allocations made in Unpack survive a failed checksum.",
    "delete is only reached when the login succeeds.",
    "Repeated bad logins make resident memory climb.",
    "realloc failure drops the original block.",
    "The allocation has no owner after the exception.",
    "Reconnecting while the worker runs corrupts the list.",
    "The mutex guard goes out of scope too early.",
    "A stalled peer pins the only worker.",
    "A client can keep the accept loop waiting.",
    "The timer callback and the main thread both change the map.",
    "No memory barrier protects the flag.",
    "The callback re-enters the lock.",
    "Every packet triggers a full table scan.",
    "Sorting is done once per element.",
    "An attacker can open connections until none are left.",
    "Token comparison stops at the first different byte.",
    "The limit on open files is reached quickly.",
)
# None of these is about releasing, waiting or cost.
ANSWERABLE = (
    "The reply leaks adjacent memory.",
    "Information leak in the reader.",
    "The reply discloses heap contents.",
    "The object is used after release.",
    "Use after release of the packet object.",
    "The lock-free queue writes past its last slot.",
    "The queue is not lock-free, and it writes past its last slot.",
    "The reader leaks up to 16 bytes of memory to the client.",
    "An out-of-bounds read can leak secrets.",
    "The function leaks uninitialized stack memory.",
    "The pointer is released twice.",
    "The buffer is released too early and then read.",
    "The function does not check whether the object was freed.",
    "The pointer is not set to null after it was freed.",
    "The account is locked after three bad passwords.",
    "A name that is too long is written past the buffer.",
    "The parser takes a name that is too long and writes past the buffer.",
    "The parser backtracks to before the start of the packet and reads there.",
    "Unbounded memory copy into a fixed buffer.",
    "The race of the player is read past the end of the table.",
    "A crafted packet crashes the server.",
    "The loop reads one element too many.",
    "The string is not terminated and is read past its end.",
    "The function does not return an error for a short packet and reads past it.",
    "A nearby free slot is read past the end of the array.",
    "Concurrent connections share the limit, and the index is read past the end.",
    "The number of records is not checked against the packet size.",
    "The lock screen name is copied without a length check.",
    "The bracket is never closed, so the parser reads past the end.",
    "A blocked user's name is copied past the buffer.",
    "The caller waits for the reply, whose length field is then trusted.",
    "A closed handle is used again.",
    "The thread index is used without a bounds check.",
)
SAYS_ENDLESS = (
    ENDLESS,
    "The loop never ends for a record of length zero.",
    "Infinite loop in the record reader.",
    "The function never returns for a record of length zero.",
    "A zero length makes the loop spin forever and use all CPU time.",
    "The reader loops endlessly.",
    "The call does not terminate for some packets.",
    "A crafted packet hangs the server in an endless loop.",
    "The loop makes no progress for a zero length.",
)
NOT_ENDLESS = (
    "The string is not terminated and is read past its end.",
    "The function does not return an error for a short packet.",
    "The function fails to return false for a bad packet.",
    "The name does not end with a zero byte.",
    "An almost endless loop over the records.",
    "This is no infinite loop, but the last step reads past the end.",
)


def about(statement: str | None, rule: str | None = None, **changes: object) -> Claim:
    return claim(Target(), **{"title": "A problem in parse", "cwe": rule, "hint": None, "statement": statement, **changes})


def seen(statement: str, rule: str | None = None) -> V.UndecidedReason | None:
    found = not_modeled(about(statement, rule))
    return None if found is None else found.reason


@pytest.mark.parametrize("reason", SAYS)
def test_words_that_always_count(reason: V.UndecidedReason) -> None:
    rows = [(text, rule) for text in SAYS[reason] for rule in (None, "CWE-20", "CWE-787", "CWE-190")]
    assert {row: found for row in rows if (found := seen(*row)) is not reason} == {}


@pytest.mark.parametrize("reason", COULD_SAY)
def test_words_that_a_rule_can_settle(reason: V.UndecidedReason) -> None:
    rows = [(text, rule) for text in COULD_SAY[reason] for rule in (None, "CWE-20")]
    assert {row: found for row in rows if (found := seen(*row)) is not reason} == {}
    assert {text: found for text in COULD_SAY[reason] if (found := seen(text, "CWE-787"))} == {}


def test_words_about_another_failure_do_not_count() -> None:
    rows = [(text, rule) for text in ANSWERABLE for rule in (None, "CWE-20", "CWE-125", "CWE-787")]
    assert {row: found for row in rows if (found := not_modeled(about(*row)))} == {}


def test_without_a_rule_the_words_have_to_name_a_fault() -> None:
    kinds = tuple(sorted(K))
    assert [text for text in UNUSUAL if not_modeled(about(text))] == []
    assert [text for text in UNUSUAL if names_fault(about(text), kinds)] == []
    named = {text for text in ANSWERABLE if names_fault(about(text), kinds)}
    assert {*ANSWERABLE} - named == {"A crafted packet crashes the server.",
                                     "The account is locked after three bad passwords."}
    text = "The map lookup returns null and is dereferenced."
    assert names_fault(about(text), (K.NULL_DEREFERENCE,)) and not names_fault(about(text), (K.OUT_OF_BOUNDS_READ,))
    assert names_fault(about(text), (K.CALLEE_PRECONDITION,)) and names_fault(about(UNUSUAL[0], "CWE-125"), ())


def test_a_claim_that_names_no_fault_gets_no_statement() -> None:
    scene, row, kinds = Scene.of(*NEEDS), about(UNUSUAL[0]), (K.OUT_OF_BOUNDS_READ,)
    refused(scene.freeze(row, NO_UB, claimed_error_kinds=kinds), R.PROPERTY_NOT_EXPRESSIBLE, "name none of the chosen faults")
    refused(scene.freeze(replace(lead(Target()), title="A problem in parse"), NO_UB, claimed_error_kinds=kinds,
                         derived_failure=UNUSUAL[0]), R.PROPERTY_NOT_EXPRESSIBLE, "name none of the chosen faults")
    _, _, proposition, state = case()
    assert [(item.reason, item.subject) for item in refutation_obstacles(row, proposition, state)] == [
        (R.PROPERTY_NOT_EXPRESSIBLE, None)]


@pytest.mark.parametrize("rule", ["CWE-685", "CWE-686", "CWE-688"])
def test_a_wrong_argument_is_answered_only_if_the_words_say_what_goes_wrong(rule: str) -> None:
    """The wrong variable can give a wrong result and nothing more, which no proof of defined behaviour rules out."""
    scene = Scene.of(*NEEDS, outside={"printf": ("i32 (ptr)", "returns; format arg1")})
    named = scene.freeze(about("printf gets a length where its format asks for a string.", rule), NO_UB)
    assert isinstance(named, FrozenProposition) and named.claimed_error_kinds == (K.CALLEE_PRECONDITION,)
    wrong = about("has_access is asked about the owner instead of the user.", rule)
    refused(scene.freeze(wrong, NO_UB), R.PROPERTY_NOT_EXPRESSIBLE, "name none of the chosen faults")
    _, _, proposition, state = case()
    assert [(item.reason, item.subject) for item in refutation_obstacles(wrong, proposition, state)] == [
        (R.PROPERTY_NOT_EXPRESSIBLE, None)]


def test_words_about_a_call_that_never_ends() -> None:
    assert {text: found for text in SAYS_ENDLESS if (found := not_modeled(about(text)))} == {}
    assert [text for text in SAYS_ENDLESS if not never_ends(about(text))] == []
    assert [text for text in NOT_ENDLESS if never_ends(about(text))] == []
    assert never_ends(about("A problem with records.", "CWE-835"))


def test_a_leak_with_a_rule_about_reading_is_a_disclosure() -> None:
    text = "Every short packet leaks heap memory."
    assert (seen(text), seen(text, "CWE-787"), seen(text, "CWE-125")) == (RELEASE, RELEASE, None)
    assert seen("Every short packet leaks a file handle.", "CWE-125") is RELEASE
    assert seen("The error path leaks heap memory.", "CWE-125") is RELEASE


def test_memory_that_ran_out_can_be_why_a_pointer_is_null() -> None:
    text = "If the process runs out of memory, malloc returns null, which is then read."
    assert (seen(text), seen(text, "CWE-476")) == (COST, None)
    assert seen("The queue grows without limit.", "CWE-476") is COST


def test_a_rule_that_limits_the_output_says_what_is_used_up() -> None:
    assert seen("A crafted length causes a huge allocation.", "CWE-789") is None
    assert seen("A crafted length causes a huge allocation.", "CWE-190") is COST
    assert seen("Unpacking takes quadratic time.", "CWE-789") is COST


@pytest.mark.parametrize(("rule", "reason"), [
    ("CWE-401", RELEASE), ("CWE-772", RELEASE), ("CWE-667", OTHERS), ("CWE-833", OTHERS), ("CWE-362", OTHERS),
    ("CWE-407", COST), ("CWE-1333", COST), ("CWE-208", COST), ("cpp/memory-never-freed", RELEASE),
    ("cpp/file-never-closed", RELEASE), ("cpp/twice-locked", OTHERS), ("cpp/unreleased-lock", OTHERS)])
def test_a_rule_alone_is_enough(rule: str, reason: V.UndecidedReason) -> None:
    alert = Alert("CodeQL", "2", None, (), None, rule, None, "warning", (), None, False, ())
    row = about("parse has a problem.", **({"alert": alert} if "/" in rule else {"cwe": rule}))
    with pytest.raises(NotRendered) as error:
        templates_for(row)
    assert (error.value.reason, error.value.subject) == (reason, None)
    refused(Scene.of(*NEEDS).freeze(row), reason, "neither show this failure nor rule it out")


def test_every_other_rule_keeps_its_templates() -> None:
    for rule in sorted({*CWE_HINTS} - {*NOT_HONEST} - {"CWE-674"}):
        assert not_modeled(about("parse has a problem.", rule)) is None, rule
    for rule in sorted(CODEQL_RULES):
        alert = Alert("CodeQL", "2", None, (), None, rule, None, "warning", (), None, False, ())
        assert not_modeled(about("parse has a problem.", alert=alert)) is None, rule


def test_one_part_of_a_claim_is_not_answered_for_all_of_it() -> None:
    both = "parse reads past the end of the packet, and an early return leaks the packet buffer."
    result = Scene.of(*NEEDS).freeze(about(both, "CWE-125"))
    refused(result, RELEASE, "'leaks'", "not one that never happens")


@pytest.mark.parametrize("reason", SAYS)
def test_a_failure_chosen_for_a_lead_counts_as_well(reason: V.UndecidedReason) -> None:
    row = replace(lead(Target()), title="A problem in parse")
    result = Scene.of(*NEEDS).freeze(row, NO_UB, derived_failure=SAYS[reason][0], claimed_error_kinds=(K.OUT_OF_BOUNDS_READ,))
    refused(result, reason, "the claim says")


@pytest.mark.parametrize("reason", SAYS)
def test_a_statement_that_was_frozen_earlier_refutes_nothing(reason: V.UndecidedReason) -> None:
    target, row, proposition, state = case()
    late = replace(row, statement=SAYS[reason][0])
    assert [(item.reason, item.subject) for item in refutation_obstacles(late, proposition, state)] == [(reason, None)]
    wrong = reopened(refuted(target, row, proposition), reason, None)
    assert f"nothing shows that the finding is {reason.value}" in check_determination(wrong, row, proposition, state)


@pytest.mark.parametrize("row", [about(ENDLESS), about("A problem with records.", "CWE-835")], ids=["words", "rule"])
def test_an_endless_loop_can_be_dismissed_but_not_confirmed(row: Claim) -> None:
    scene = Scene.of(*NEEDS)
    frozen = scene.frozen(row, NO_UB, claimed_error_kinds=())
    assert frozen.claimed_error_kinds == () and "fuel'" in frozen.statement.source
    assert "- The finding is taken to report: a call that never ends." in frozen.reading
    assert any("dismiss the finding, but not confirm it" in line for line in frozen.reading)
    refused(scene.freeze(about("parse has a problem."), NO_UB, failure_classes=(V.FailureClass.NULL_POINTER,)),
            R.PROPERTY_NOT_EXPRESSIBLE, "claimed_error_kinds")

    target, given, proposition, _ = case()
    example = confirmed(target, given, proposition).counterexample
    assert example is not None and example.model_error is K.OUT_OF_BOUNDS_READ
    assert counterexample_matches(row, proposition, example)
    assert not counterexample_matches(row, replace(proposition, claimed_error_kinds=()), example)


def test_a_statement_without_a_fault_answers_only_a_claim_about_an_endless_loop() -> None:
    _, _, proposition, state = case()
    without = replace(proposition, claimed_error_kinds=())

    def reasons(row: Claim) -> set[V.UndecidedReason | None]:
        return {item.reason for item in refutation_obstacles(row, without, state) if item.subject is None}

    assert (reasons(about(ENDLESS)), reasons(about("parse has a problem."))) == (set(), {R.PROPERTY_NOT_EXPRESSIBLE})


def test_only_a_variant_that_was_still_running_shows_that_an_endless_loop_would_be_noticed() -> None:
    target, missing = Target(), "the statement was not shown to fail where the claimed issue is real"
    endless, overrun = about(ENDLESS), claim(target)

    def problems(row: Claim, kinds: tuple[V.ModelErrorKind, ...], **changes: Any) -> tuple[str, ...]:
        proposition = freeze(target, row, claimed_error_kinds=kinds, claimed_endings=() if kinds else (V.RunEnding.NEVER_ENDS,))
        result = refuted(target, row, proposition)
        assert result.sensitivity is not None
        result = replace(result, sensitivity=replace(result.sensitivity, **changes))
        assert closed(result) == result
        return check_determination(result, row, proposition, target.checked(row, proposition))

    ran_on = {"model_error": None, "ending": V.RunEnding.NEVER_ENDS}
    assert problems(endless, (), **ran_on) == ()
    assert problems(endless, (), model_error=None) == (missing,)
    assert problems(endless, (), model_error=None, ending=V.RunEnding.ABORTS) == (missing,)
    assert problems(endless, ()) == (missing,)
    assert problems(endless, (), **ran_on, native=native(reproduced=False)) == (missing,)
    assert problems(overrun, (K.OUT_OF_BOUNDS_READ,), **ran_on) == (missing,)
    assert problems(about("parse has a problem."), (), **ran_on) == (
        "neither the rule nor the words of the claim say that a call never ends, and the statement names no fault",)


@pytest.mark.parametrize(("symbol", "waits"), [
    ("recv", True), ("dbg_msg", True), ("_Z7dbg_msgPKcS0_z", True), ("pthread_mutex_lock", True), ("fread", True),
    ("helper@src/parse.c", True), ("strlen", False), ("snprintf", False), ("_ZNSt13runtime_errorC1EPKc", False),
    ("_ZSt24__throw_out_of_range_fmtPKcz", False), ("_ZNSt6vectorIhSaIhEE6insertEv", False),
    ("_ZNSt6vectorI6WidgetSaIS0_EE6insertEv", True), ("strlen_later", True), ("memcpy@src/parse.c", False)])
def test_which_functions_outside_the_model_could_wait(symbol: str, waits: bool) -> None:
    assert may_wait(symbol) is waits


def test_an_endless_call_could_wait_in_a_function_outside_the_model() -> None:
    clause = {"recv": "returns; changes arg2, arg3.toNat", "strlen": "returns"}
    for name, compiled in (("recv", "i64 (i32, ptr, i64, i32)"), ("strlen", "i64 (ptr)")):
        scene = Scene.of(*NEEDS, outside={name: (compiled, clause[name])})
        result = scene.freeze(about(ENDLESS), NO_UB, claimed_error_kinds=())
        if name == "strlen":
            assert isinstance(result, FrozenProposition)
            continue
        refused(result, OTHERS, "external:recv", "recv", "could wait forever")
        assert isinstance(scene.freeze(claim(Target(), hint=None)), FrozenProposition)


def test_every_statement_names_what_it_leaves_out() -> None:
    text = " ".join(Scene.of(*NEEDS).frozen(claim(Target(), hint=None)).reading)
    for words in ("are released again", "a lock is held too long", "How long a call takes"):
        assert text.count(words) == 1
