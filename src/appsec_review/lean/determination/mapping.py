"""From a claim and a choice to one frozen proposition, or to a recorded reason why there is none.

Someone else, usually a model, reads the claim and makes a ``Choice``: a function, a property and
its expressions. ``freeze`` checks that the choice can answer the claim, renders the statement and
returns the proposition. It refuses a choice whose proof would leave room for the claimed failure:

* a rule for which no statement here is honest
* a proof of no undefined behaviour for a claim about a number that wrapped around, which is defined
* a property that a wrapped value would also have
* a function that does not cover all claimed code, or not every way that code is reached
* a failure the model could never report, so that its absence says nothing
* an exception as a proper end, for a claim that is or could be about the exception or a crash
* a stop of the program as a proper end, for a claim that a stop could confirm, or that mentions one
* another program as a proper end, for a claim that could be about what gets started
* a release by a function outside the model, for a claim that could be about the wrong way to release
* a function that can hand on data that was never set, for a claim about such data, unless the property says
  that the data is set. The model reports such data where it is used, not where it is copied
* any statement for a claim that is or could be about running out of stack, which no model shows
* any statement for a claim that is or could be about something never released, about locks or other threads, or
  about how long a call takes and how much it uses
* a function that calls one outside the model which could wait forever, for a claim that a call never ends
* a proof of no undefined behaviour for a claim that no rule explains and whose words name none of the chosen faults
* a statement that leaves out a kind of failure which the author reads in a claim that no rule explains

An explanation says what to change, so it can be given back to whoever chose.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
import re
from types import MappingProxyType

from .acceptance import undecided
from .blind_spots import (
    ABOUT_EXCEPTIONS,
    ENDS,
    EXCEPTION,
    MAYBE_UNSET,
    STACK_ASSUMPTION,
    THROWS_NOT,
    about_a_stop,
    failure_of,
    hint_of,
    out_of_stack,
    rule_of,
    why_left_over,
    why_unset,
    words_of,
)
from .claims import Claim, PropertyHint
from .component import ComponentContract
from .dependencies import proposition_dependencies
from .expressions import (
    IS_SET,
    Sort,
    Term,
    alternatives,
    called,
    has_input,
    has_output,
    not_in,
    reached_through,
    required,
    set_in_result,
    show,
)
from .failures import (
    NOT_COVERED,
    NOT_HONEST,
    check_classes,
    endings_of,
    faults_of,
    needs_classes,
    why_not_covered,
)
from .identity import Agent
from .inventory import CallGraph
from .model import ModelFunction, ModelManifest, assumption_index, check_manifest
from .proposition import ClaimMapping, FrozenProposition, Property, check_proposition, used_assumptions
from .render import (
    NotRendered,
    Question,
    Versions,
    check_modeled,
    describe,
    read_versions,
    render_statement,
    version_of,
)
from .result import DeterminationResult
from .tracing import functions_at, may_be_generated
from .unmodeled import NOT_NAMED, may_wait, names_fault, never_ends, not_modeled, why_may_wait
from .vocabulary import (
    DependencyKind,
    FailureClass,
    FunctionRole,
    ModelErrorKind,
    PropertyTemplate,
    UndecidedReason,
)


# How a returned or stored number has to relate to the exact one for a wrapped value to be excluded.
_WRAPAROUND = MappingProxyType({
    "CWE-190": ("=", "≥"),
    "CWE-191": ("=", "≤"),
    **dict.fromkeys((
        "CWE-197", "CWE-681", "CWE-682", "cpp/arithmetic-with-extreme-values", "cpp/bad-addition-overflow-check",
        "cpp/integer-multiplication-cast-to-long", "cpp/integer-overflow-tainted", "cpp/tainted-arithmetic",
        "cpp/uncontrolled-arithmetic"), ("=",)),
})
# Rules about which program or command runs, and words that say so.
_ABOUT_STARTING = frozenset(f"CWE-{number}" for number in (
    73, 74, 77, 78, 88, 94, 95, 96, 98, 114, 250, 269, 271, 272, 273, 403, 426, 427, 428, 494, 829))
_STARTS = re.compile(r"\bexec\w*|\bcommands?\b|\bshell\w*|\bspawn\w*|\binject\w*|\blaunch\w*|\bstart(?:s|ed|ing)?\b|\bruns?\b"
                     r"|\brunning\b|\bscripts?\b|\bbinar(?:y|ies)\b|\bprivilege\w*|\binherit\w*|\bdescriptors?\b", re.I)
# Rules about memory released in a way that does not fit where it came from, and words that say so.
_ABOUT_ORIGIN = frozenset({
    "CWE-590", "CWE-761", "CWE-762", "CWE-763", "cpp/new-array-delete-mismatch", "cpp/new-delete-array-mismatch",
    "cpp/new-free-mismatch"})
_RELEASED = (r"(?:\w*free(?:[ds]|ing)?\b|(?:releas|delet|dealloc|destroy|dispos)\w*|closing\b"
             r"|\w*(?<!dis)(?<!en)close[ds]?\b)")
_UNFIT = r"(?:wrong|different|incorrect|improper|invalid|illegal|bad|unmatched|incompatible|not (?:\w+ )?meant)\b"
_ELSEWHERE = r"(?:stack|static|global|local|automatic|non-?heap|interior|inner|offset|middle)\b"
_ORIGIN = re.compile("|".join((
    r"mis-?match\w*", rf"\b{_UNFIT}[^.]{{0,60}}\b{_RELEASED}", rf"\b{_RELEASED}[^.]{{0,60}}\b{_UNFIT}",
    rf"\b{_ELSEWHERE}[^.]{{0,60}}\b{_RELEASED}", rf"\b{_RELEASED}[^.]{{0,60}}\b{_ELSEWHERE}",
    r"\bnon-?heap\b|\b(?:not|never|n't) (?:\w+ ){0,3}(?:heap|allocated|obtained|opened|created|returned)\b",
    r"\b(?:start|beginning|base) of (?:the |its |an? )?(?:\w+ )?(?:buffer|block|allocation|object|memory)\b",
    r"\b(?:allocated|obtained|opened|created|came|comes) (?:with|by|through|using|via|from)\b",
    r"\bdelete ?\[|\binstead of\b")), re.I)
_TWICE = re.compile(r"\bdouble[- ](?:free|release|delete|close)|\btwice\b|\bsecond (?:time|free|release|call)\b"
                    r"|\balready (?:been )?(?:freed|released|deleted|closed)\b", re.I)
_TWICE_RULES = frozenset({"CWE-415", "CWE-1341", "cpp/double-free"})
_TURNED = MappingProxyType({"=": "=", "≥": "≤", "≤": "≥"})
_AT_LEAST = ("readable", "writable", "initialized", "plain")


@dataclass(frozen=True, slots=True)
class Choice:
    """What has to be decided about a claim before its statement can be written."""

    function_id: str
    property: Property
    rationale: str
    author: Agent
    claimed_error_kinds: tuple[ModelErrorKind, ...] = ()
    derived_failure: str | None = None
    disputed_assumption_ids: tuple[str, ...] = ()
    failure_classes: tuple[FailureClass, ...] = ()


def freeze(claim: Claim, choice: Choice, contract: ComponentContract, manifest: ModelManifest,
           graph: CallGraph) -> FrozenProposition | DeterminationResult:
    """The one proposition the choice stands for, or an undecided result that says what is wrong with it."""
    try:
        return _freeze(claim, choice, contract, manifest, graph)
    except NotRendered as error:
        return undecided(claim, error.reason, error.explanation, subject=error.subject, contract=contract.ref,
                         model=manifest.ref)


def templates_for(claim: Claim) -> tuple[PropertyTemplate, ...]:
    """The templates that can answer the claim. Raises ``NotRendered`` when none can."""
    rule = rule_of(claim)
    _check_stack(claim)
    if rule is not None and rule in NOT_HONEST:
        raise NotRendered(UndecidedReason.RULE_NOT_MAPPED, f"{rule} has no template: {NOT_HONEST[rule]}", rule)
    if rule is not None and rule in NOT_COVERED:
        raise NotRendered(UndecidedReason.FAILURE_NOT_COVERED,
                          f"{rule} is about {NOT_COVERED[rule].value}, and no statement covers that", rule)
    _check_shown(claim)
    rows, unset = _by_rule(claim), why_unset(claim) is not None
    if not rows and not unset:
        raise NotRendered(UndecidedReason.RULE_NOT_MAPPED, f"{rule} has no template" + (
            " unless the claim says that something is not initialized" if rule == MAYBE_UNSET else ""), rule)
    return _with_postcondition(rows) if unset or why_left_over(claim) is not None else rows


def _check_stack(claim: Claim, derived_failure: str | None = None) -> None:
    if why := out_of_stack(claim, derived_failure):
        raise NotRendered(UndecidedReason.STACK_USE_NOT_MODELED, why, STACK_ASSUMPTION)


def _check_shown(claim: Claim, derived_failure: str | None = None) -> None:
    if about := not_modeled(claim, derived_failure):
        raise NotRendered(about.reason, about.text)


def _check_waiting(claim: Claim, choice: Choice, question: Question) -> None:
    """The statement says that every call ends, but only if every function outside the model returns."""
    if waits := next((row for row in question.outside if may_wait(row.symbol)), None):
        if FailureClass.ENDLESS_LOOP in choice.failure_classes or never_ends(claim, choice.derived_failure):
            raise NotRendered(UndecidedReason.CONCURRENCY_NOT_MODELED, why_may_wait(waits.symbol), waits.assumption_id)


def _by_rule(claim: Claim) -> tuple[PropertyTemplate, ...]:
    """The templates that answer the rule of the claim, or all of them if it has no rule."""
    hint = hint_of(claim)
    if hint is None:
        return tuple(PropertyTemplate) if rule_of(claim) is None else ()
    if PropertyTemplate.POSTCONDITION in hint.templates:
        return tuple(row for row in hint.templates if row is not PropertyTemplate.NO_UNDEFINED_BEHAVIOR)
    return hint.templates


def _with_postcondition(rows: tuple[PropertyTemplate, ...]) -> tuple[PropertyTemplate, ...]:
    return tuple(dict.fromkeys((*(rows or (PropertyTemplate.NO_UNDEFINED_BEHAVIOR,)), PropertyTemplate.POSTCONDITION)))


def _freeze(claim: Claim, choice: Choice, contract: ComponentContract, manifest: ModelManifest,
            graph: CallGraph) -> FrozenProposition:
    _same_snapshot(claim, contract, manifest, graph)
    allowed = templates_for(claim)
    _check_stack(claim, choice.derived_failure)
    _check_shown(claim, choice.derived_failure)
    if why_unset(claim, choice.derived_failure) or why_left_over(claim, choice.derived_failure):
        allowed = _with_postcondition(allowed)
    if claim.statement is None and choice.derived_failure is None:
        raise NotRendered(UndecidedReason.NO_CLAIMED_FAILURE,
                          "the claim names no failure, and none was chosen for it in derived_failure")
    if claim.statement is not None and choice.derived_failure is not None:
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          "the claim names its own failure, so derived_failure has to be left out")
    named = choice.failure_classes
    if named and not needs_classes(claim):
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          f"{rule_of(claim)} says what kind of failure is claimed, so failure_classes has to be left out")
    check_classes(claim, named)
    if choice.property.template not in allowed:
        wrapped = rule_of(claim) in _WRAPAROUND
        raise NotRendered(
            UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
            f"{choice.property.template.value} cannot answer {rule_of(claim) or 'this claim'}; use "
            + " or ".join(row.value for row in allowed)
            + (". A number that wraps around or loses bits is defined behaviour in many cases, so it has to be "
               "compared with the exact value" if wrapped else ""))
    if choice.property.may_throw:
        _check_may_throw(claim, choice)
    kinds = _claimed_kinds(claim, choice)
    if misfit := why_not_covered(claim, choice.property, kinds, named):
        raise NotRendered(misfit.reason, misfit.text)
    reported = tuple(sorted({*kinds, *faults_of(named)}))
    if choice.property.may_abort:
        _check_may_abort(claim, choice, reported)
    function = _function(choice.function_id, contract, manifest, graph)
    versions = read_versions(choice.property, function, contract, manifest)
    questions, others = versions.questions, versions.function_ids[1:]
    for question in questions:
        _check_started(claim, choice, question)
        _check_origin(claim, choice, reported, question)
        _check_unset(claim, choice, reported, question)
        _check_waiting(claim, choice, question)
    claimed = _claimed_functions(claim, graph)
    covered = {row.key: row for item in versions.function_ids for row in manifest.closure(item)}
    _check_reached(claimed, versions, covered, contract, manifest, graph)
    if choice.property.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR and kinds:
        _check_reportable(kinds, [row for key, row in covered.items() if key in claimed], manifest, questions)
    if choice.property.template is PropertyTemplate.POSTCONDITION:
        for question in questions:
            _check_wraparound(rule_of(claim), question)
    try:
        draft = FrozenProposition(
            f"proposition:{claim.claim_id}", claim.ref, manifest.snapshot, contract.ref, manifest.ref,
            function.function_id, tuple(row.function_id for row in covered.values()), versions.property, kinds,
            tuple(dict.fromkeys(row.precondition_id for question in questions for row, _ in question.preconditions)),
            used_assumptions(function.function_id, contract, manifest, others), _disputed(choice, kinds, questions),
            render_statement(*questions), (),
            ClaimMapping(choice.author, choice.rationale, choice.derived_failure, tuple(sorted(named))),
            proposition_dependencies(claim, function.function_id, contract, manifest, graph, others), others,
            endings_of(claim, named))
        result = FrozenProposition.from_mapping(
            replace(draft, reading=describe(draft, claim, contract, manifest).lines).to_dict())
    except NotRendered:
        raise
    except ValueError as error:
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          f"the choice cannot be recorded: {error}") from error
    problems = check_proposition(result, claim, contract, manifest)
    if problems:
        raise NotRendered(UndecidedReason.TOOL_FAILURE, "; ".join(problems))
    return result


def _check_may_throw(claim: Claim, choice: Choice) -> None:
    """An exception is no proper end when it could be the failure that is claimed.

    Findings about memory often mention a crash as what follows. There the rule names undefined
    behaviour, which stays a failure, so a crash alone does not count against the choice.
    """
    rule, hint, text = _said(claim, choice)
    undefined = (hint is not None and bool(hint.error_kinds)
                 and choice.property.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR)
    said = EXCEPTION.search(THROWS_NOT.sub(" ", text)) or (None if undefined else ENDS.search(text))
    about = sorted({row for row in (rule, claim.cwe) if row is not None} & ABOUT_EXCEPTIONS)
    if about:
        why = f"{about[0]} is about exceptions, crashes or denial of service"
    elif claim.statement is None and hint is None:
        why = "the claim names no failure, so it could be about an exception or a crash"
    elif said:
        why = f"the claim says {said[0]!r}, so it could be about an exception or a crash"
    else:
        return
    raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                      f"may_throw: {why}, and the statement would accept that as a proper end. Leave may_throw out")


def _check_may_abort(claim: Claim, choice: Choice, kinds: tuple[ModelErrorKind, ...]) -> None:
    """A stop of the program is no proper end when it could be the failure that is claimed, or a part of it."""
    if why := about_a_stop(claim, kinds, choice.derived_failure):
        raise NotRendered(UndecidedReason.STOP_NOT_ACCEPTED,
                          f"may_abort: {why}, and the statement would accept that the program stops. Leave may_abort out",
                          choice.function_id)


def _check_started(claim: Claim, choice: Choice, question: Question) -> None:
    """A call such as ``execv`` ends the program by starting another one, which could be what is claimed."""
    ending = [row for row in question.outside if row.ends] if question.stops else []
    if not ending:
        return
    rule, _, text = _said(claim, choice)
    said = _STARTS.search(text) or re.search(r"\b(?:" + "|".join(re.escape(row.symbol) for row in ending) + r")\b", text)
    about = sorted({row for row in (rule, claim.cwe) if row is not None} & _ABOUT_STARTING)
    if about or said:
        why = f"{about[0]} is about what a program starts or passes on" if about else (
            f"the claim says {said[0]!r}, so it could be about what gets started" if said else "")
        raise NotRendered(UndecidedReason.STOP_NOT_ACCEPTED,
                          f"may_abort: {why}, and the statement would accept that {ending[0].symbol} ends this program, "
                          "whatever takes its place. Leave may_abort out", choice.function_id)


def _check_origin(claim: Claim, choice: Choice, kinds: tuple[ModelErrorKind, ...], question: Question) -> None:
    """A ``releases`` clause does not check that the object came from the function that belongs to it.

    A condition such as ``from_malloc(arg1)`` does not help. It names a kind of memory, and an object
    from ``fopen`` has the same kind as any other that comes from malloc.
    """
    releasing = [row for row in question.outside if row.releases is not None]
    if not releasing:
        return
    rule, _, text = _said(claim, choice)
    about = sorted({row for row in (rule, claim.cwe) if row is not None} & _ABOUT_ORIGIN)
    said = _ORIGIN.search(text)
    if about:
        why = f"{about[0]} is about memory released in a way that does not fit where it came from"
    elif said:
        why = f"the claim says {said[0]!r}, so it could be about memory released in the wrong way"
    elif ModelErrorKind.INVALID_FREE in kinds and rule not in _TWICE_RULES and not _TWICE.search(text):
        why = "the claim is about an invalid release and does not say that it is a second one"
    else:
        return
    raise NotRendered(
        UndecidedReason.DISPUTED_ASSUMPTION,
        f"{why}. {releasing[0].symbol} is outside the model, and what the contract says about it does not check that "
        "what it releases came from the function that belongs to it", releasing[0].assumption_id)


def _check_unset(claim: Claim, choice: Choice, kinds: tuple[ModelErrorKind, ...], question: Question) -> None:
    """The model reports data that was never set where it is used, not where it is copied.

    So for a claim about such data, a function that can hand memory on needs a property that says the data is
    set. It may say nothing else that the claim does not, because a false property confirms the claim.
    If it says so of a result in a register, it has to cover each member that is not a part of a union.
    """
    function = question.function
    returned = next((row for row in function.registers if row.parameter is None), None)
    is_set = "" if returned is None else f". For the result, which is a structure in a register, write {IS_SET}(result)"
    old, why = why_left_over(claim, choice.derived_failure), why_unset(claim, choice.derived_failure)
    if why is None and ModelErrorKind.UNINITIALIZED_READ in kinds:
        why = "the claim is taken to report data that was never set"

    def refused(because: str, what: str, subject: str = function.function_id) -> NotRendered:
        return NotRendered(UndecidedReason.UNSET_DATA_NOT_COVERED, f"{because}. {what}", subject)

    template, ways = choice.property.template, dict(question.ways_out)
    ensures = question.term("ensures") if template is PropertyTemplate.POSTCONDITION else None
    if old is not None and (template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR
                            or ensures is not None and _says_set(ensures, {*ways}, lambda row: False)):
        raise refused(old, "Such data counts as set, so neither no_undefined_behavior nor initialized(...)"
                           f"{'' if returned is None else f' nor {IS_SET}(...)'} tells it from "
                           "the right data. Use postcondition and say what the bytes or the result have to be")
    if why is None:
        return
    for row in question.outside:
        if row.unclear:
            raise refused(why, f"{function.qualified_name} can pass data on through {' and '.join(row.unclear)} of "
                               f"{row.symbol}, which is outside the model, and the contract does not say whether the data "
                               "there has to be set. Its clause 'requires' can say so, for example with initialized(...)",
                          row.assumption_id)
    if not ways:
        if ensures is not None and old is None and PropertyTemplate.POSTCONDITION not in _by_rule(claim):
            raise refused(why, f"{function.qualified_name} has nothing through which it could hand memory to its caller, "
                               "so only a use of the data matters. Use no_undefined_behavior")
        return
    through, signs = " or ".join(ways.values()), _WRAPAROUND.get(rule_of(claim) or "")
    if ensures is None:
        raise refused(why, "The model reports such data where it is used, not where it is copied, and "
                           f"{function.qualified_name} can hand memory to its caller through {through}. Use postcondition "
                           "and say that the bytes the finding is about are set after the call, as in "
                           f"result.toInt = 0 → initialized(<place>, <size>){is_set}")
    if not _says_set(ensures, {*ways}, lambda row: old is not None or signs is not None and _is_exact(row, signs)):
        raise refused(why, "ensures has to say that the bytes the finding is about are set after the call, with "
                           f"initialized(<place>, <size>), a place reached through {through}, and a size above 0. Only a "
                           "condition on what the call returned or stored, such as an error code, or a null test of a "
                           "pointer on the way to that place may excuse it. It may claim nothing else, because the finding "
                           f"would count as confirmed if that were false{is_set}. This does not fit: {show(ensures, False)}")
    if returned is not None and (covered := set_in_result(ensures)) is not None and (
            left := [called(row, returned) for row in returned.members if not row.variant and not_in(row, covered)]):
        raise refused(why, f"ensures says that a part of the result is set, but not that {', '.join(left)} is. {IS_SET}(result) "
                           "says so for each member that is not a part of a union. This does not fit: "
                           f"{show(ensures, False)}")


def _says_set(term: Term, ways: set[str], also: Callable[[Term], bool]) -> bool:
    """Whether the condition says that bytes the caller can reach are set, and nothing else but what ``also`` allows."""
    if term.op == "∧":
        rows = [(row, _says_set(row, ways, also)) for row in required(term)]
        return any(done for _, done in rows) and all(done or also(row) for row, done in rows)
    if term.op == "→":
        return (all(_excuses(row, "≠", term.args[1], ways) for row in required(term.args[0]))
                and _says_set(term.args[1], ways, also))
    if term.op == "∨":
        rows = [(row, _says_set(row, ways, also)) for row in alternatives(term)]
        return any(done for _, done in rows) and all(done or _excuses(row, "=", term, ways) for row, done in rows)
    if term.op == "every":
        return _says_set(term.args[0], ways, also)
    if set_in_result(term) is not None:
        return True
    if term.op != "fact" or term.name != "initialized" or term.before:
        return False
    place, size = term.args
    return _is_handed_on(place, ways) and not (size.op == "number" and size.value < 1)


def _is_handed_on(place: Term, ways: set[str]) -> bool:
    *_, start = reached_through(place)
    return start.op == "result" or show(start) in ways


def _excuses(row: Term, sign: str, what: Term, ways: set[str]) -> bool:
    """Whether bytes may stay unset in this case: the call reports it, or a pointer that leads to them is null.

    A report is a value. Facts such as terminated(...) are none, because they can be false only for data that was
    never set. A value stored where the function only reads is the caller's own.
    """
    facts = [item for item in row.walk() if item.op == "fact"]
    if (has_output(row) and not has_input(row)
            and all(item.sort is not Sort.CONDITION and item.args and _is_handed_on(item.args[0], ways) for item in facts)):
        return True
    if row.op != sign or not any(side.op == "null" for side in row.args):
        return False
    places = [item.args[0] for item in what.walk() if item.op == "fact" and item.name == "initialized"]
    return bool(places) and all(any(side in reached_through(place) for side in row.args) for place in places)


def _said(claim: Claim, choice: Choice) -> tuple[str | None, PropertyHint | None, str]:
    """The rule of the claim, the failure that rule names if it names one, and all words that say what is claimed."""
    return rule_of(claim), failure_of(claim), words_of(claim, choice.derived_failure)


def _same_snapshot(claim: Claim, contract: ComponentContract, manifest: ModelManifest, graph: CallGraph) -> None:
    if claim.snapshot is None or not claim.locations:
        raise NotRendered(UndecidedReason.INCOMPLETE_CLAIM,
                          f"the claim names no {'snapshot' if claim.snapshot is None else 'location'}")
    others = {"contract": contract.snapshot, "model": manifest.snapshot, "inventory": graph.inventory.snapshot}
    different = [name for name, row in others.items() if not row.same_source(claim.snapshot)]
    if different:
        raise NotRendered(UndecidedReason.SNAPSHOT_MISMATCH,
                          f"the {' and '.join(different)} describe other source than the claim")
    problems = list(check_manifest(manifest, contract))
    if manifest.inventory != graph.inventory.ref:
        problems.append("the model was made from a different inventory")
    if problems:
        raise NotRendered(UndecidedReason.SNAPSHOT_MISMATCH, "; ".join(problems))


def _claimed_kinds(claim: Claim, choice: Choice) -> tuple[ModelErrorKind, ...]:
    """The faults that confirm the claim. A rule that names them leaves nothing to choose.

    Another way for a call to end than by returning is no fault of the model. ``endings_of`` names those.
    """
    hint, rule = hint_of(claim), rule_of(claim)
    chosen = tuple(sorted(set(choice.claimed_error_kinds)))
    if hint is not None or rule is not None:
        # A rule without an entry gets here only if the claim is about data that was never set.
        fixed = hint.error_kinds if hint is not None else (ModelErrorKind.UNINITIALIZED_READ,)
        if chosen and set(chosen) != set(fixed):
            raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                              f"{hint.basis if hint is not None else rule} reports "
                              f"{', '.join(fixed) or 'no fault of the model'}, not {', '.join(chosen)}")
        chosen = tuple(sorted(set(fixed)))
    if not chosen and choice.property.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR and not (
            choice.failure_classes or never_ends(claim, choice.derived_failure)):
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          "claimed_error_kinds has to name the fault that the claim reports")
    if chosen and choice.property.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR and not names_fault(
            claim, chosen, choice.derived_failure):
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, f"{NOT_NAMED}: {', '.join(chosen)}")
    return chosen


def _function(function_id: str, contract: ComponentContract, manifest: ModelManifest,
              graph: CallGraph) -> ModelFunction:
    function = manifest.function(function_id)
    if contract.function(function_id) is None or function is None:
        raise NotRendered(UndecidedReason.FUNCTION_NOT_IN_SCOPE,
                          f"{function_id} is not a function of the component contract and its model", function_id)
    if not function.in_target or function.compiler_generated or function.key not in graph.rows:
        raise NotRendered(UndecidedReason.FUNCTION_NOT_IN_SCOPE,
                          f"{function.qualified_name} is not written in the target's own source", function_id)
    check_modeled(function, manifest)
    return function


def compiled_code(function: ModelFunction, graph: CallGraph) -> frozenset[str]:
    """The keys of everything that any compiled version of the function can run, covered or not."""
    return frozenset(item for key, row in graph.rows.items() if version_of(row) == version_of(function)
                     for item in graph.closure(key))


def _claimed_functions(claim: Claim, graph: CallGraph) -> frozenset[str]:
    """The keys of every compiled function at a place the claim names."""
    found: set[str] = set()
    for place in claim.locations:
        where = f"{place.path}:{place.start_line}"
        keys = functions_at(place, graph)
        if not keys or may_be_generated(place, graph):
            raise NotRendered(UndecidedReason.CODE_NOT_TRACEABLE,
                              f"no compiled function of the target is known to hold {where}" if not keys else
                              f"{where} may run as part of a function that the compiler generated", where)
        found |= keys
    return frozenset(found)


def _check_reached(claimed: frozenset[str], versions: Versions, covered: Mapping[str, ModelFunction],
                   contract: ComponentContract, manifest: ModelManifest, graph: CallGraph) -> None:
    """The statement covers all claimed code and every call that reaches it.

    The chosen function is covered for all inputs the contract allows. Other claimed code is
    covered only as the chosen function calls it, so it must not be reached any other way. A
    later version could add another way in, so an assumption has to record who calls that code.

    Claimed code may be missing in one case: a compiled version of the chosen function that is left out
    can run it, and the statement covers another compiled version of that same code. No refutation is
    accepted then, because the claimed place holds code that the statement lacks.
    """
    function, stated = versions.questions[0].function, {row.function.key for row in versions.questions}
    left_out = {key for key in compiled_code(function, graph) - {*covered}
                if version_of(graph.rows[key]) in {version_of(row) for row in covered.values()}}
    recorded = {pin for item in used_assumptions(
        function.function_id, contract, manifest, versions.function_ids[1:])
                for pin in assumption_index(contract, manifest)[item].describes if pin.sha256 is not None}

    def refused(what: str, key: str) -> NotRendered:
        return NotRendered(UndecidedReason.FUNCTION_NOT_IN_SCOPE,
                           f"a statement about {function.qualified_name} does not cover {name}: {what}", key)

    for start in sorted(claimed - stated - left_out):
        name = graph.rows[start].qualified_name
        if start not in covered:
            raise refused(f"{function.qualified_name} does not call it", start)
        if graph.inventory.incomplete_units:
            raise refused("part of the target did not compile, so its other callers are unknown", start)
        everywhere = {graph.dependency(DependencyKind.PROGRAM, "program"),
                      graph.dependency(DependencyKind.TRANSITIVE_CALLERS, start)}
        seen, pending = {*stated, start}, [start]
        while pending:
            key = pending.pop()
            at = graph.rows[key].qualified_name
            scoped = contract.function(covered[key].function_id)
            if graph.rows[key].address_taken:
                raise refused(f"{at} can be called through a pointer", key)
            if scoped is not None and scoped.role is FunctionRole.ENTRY:
                raise refused(f"{at} can also be called from outside the component", key)
            for caller in sorted(graph.callers(key)):
                if caller not in covered:
                    row = graph.rows[caller]
                    raise refused(f"{at} is also called by {row.qualified_name}"
                                  f"{f', as compiled in {row.unit}' if row.unit else ''}", caller)
                if caller not in seen:
                    seen.add(caller)
                    pending.append(caller)
            if not recorded & {*everywhere, graph.dependency(DependencyKind.DIRECT_CALLERS, key)}:
                raise refused(f"no assumption it uses records the callers of {at}. Add an assumption that describes "
                              f"direct_callers of {key} to a precondition", key)


def _check_reportable(kinds: tuple[ModelErrorKind, ...], claimed: Iterable[ModelFunction], manifest: ModelManifest,
                      questions: Iterable[Question]) -> None:
    """Compiled code can lack an operation the source has. The model then has no such fault to find.

    A call to a function outside the model also counts, if what is required of the call rules the fault out.
    """
    outside = {row.assumption_id: row.detects for question in questions for row in question.outside}
    for row in claimed:
        covered = manifest.closure(row.function_id)
        called = {item for part in covered for item in part.assumption_ids}
        possible = {kind for item in covered for kind in item.possible_errors}.union(
            *(detects for item, detects in outside.items() if item in called))
        if not possible & set(kinds):
            raise NotRendered(
                UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                f"the model of {row.qualified_name}{f' from {row.unit}' if row.unit else ''} has no operation that could "
                f"report {' or '.join(kinds)}, so it cannot show whether the claimed failure happens", row.function_id)


def _is_exact(term: Term, signs: tuple[str, ...]) -> bool:
    """Whether a wrapped value breaks the condition, unless the call reports a failure instead.

    A condition or an alternative may only be about what the call returned or stored, such as an
    error code. One about the input would be a precondition that no assumption stands behind.
    """
    def signal(row: Term) -> bool:
        return has_output(row) and not has_input(row)

    if term.op == "∧":
        return any(_is_exact(row, signs) for row in term.args)
    if term.op == "→":
        return signal(term.args[0]) and _is_exact(term.args[1], signs)
    if term.op == "every":
        return _is_exact(term.args[0], signs)
    if term.op == "∨":
        exact = [_is_exact(row, signs) for row in term.args]
        return any(exact) and all(done or signal(row) for done, row in zip(exact, term.args))
    if term.op in _TURNED:
        left, right = term.args
        ways = [(term.op, left, right), (_TURNED[term.op], right, left)]
    elif term.op == "fact" and term.name in _AT_LEAST:
        place, size = term.args
        ways = [("≥", place, size)]
    else:
        return False
    # A negative number that wraps becomes large, so "at least" excludes nothing below zero.
    return any(sign in signs and has_output(output) and has_input(exact) and not has_output(exact)
               and (sign != "≥" or exact.low is not None and exact.low >= 0) for sign, output, exact in ways)


def _check_wraparound(rule: str | None, question: Question) -> None:
    ensures, signs = question.term("ensures"), _WRAPAROUND.get(rule or "")
    if signs is None or _is_exact(ensures, signs):
        return
    also = {"≥": " or at least it, where it cannot be negative", "≤": " or at most it"}
    raise NotRendered(
        UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
        f"ensures: for {rule} the result, or memory after the call, has to equal the exact value computed from the "
        f"input{''.join(also[row] for row in signs if row in also)}. Only a condition on the result alone, such as an "
        f"error code, may excuse it. A limit on the input belongs in the contract, as a precondition with an assumption "
        f"behind it. A value that wrapped around could satisfy {show(ensures, False)}")


def _disputed(choice: Choice, kinds: tuple[ModelErrorKind, ...], questions: Iterable[Question]) -> tuple[str, ...]:
    """The chosen ones, and the assumption that memory never runs out when a null pointer is claimed."""
    rows = set(choice.disputed_assumption_ids)
    if ModelErrorKind.NULL_DEREFERENCE in kinds:
        rows.update(item for question in questions for need, term in question.preconditions if term is None
                    for item in need.assumption_ids)
    return tuple(sorted(rows))
