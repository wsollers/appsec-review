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

An explanation says what to change, so it can be given back to whoever chose.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
import re
from types import MappingProxyType

from .acceptance import undecided
from .claims import Claim, PropertyHint
from .component import ComponentContract
from .dependencies import proposition_dependencies
from .expressions import Term, has_input, has_output, show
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
from .rules import hint_for
from .tracing import functions_at, may_be_generated
from .vocabulary import (
    DependencyKind,
    FunctionRole,
    ModelErrorKind,
    PropertyTemplate,
    UndecidedReason,
)

_POLICY = "whether an access should have been allowed is a policy that the code does not state"
_ONE_CALL = "a statement covers what one call does, and this is about what many calls add up to"
_NOT_HONEST = MappingProxyType({
    **dict.fromkeys(("CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863"), _POLICY),
    "CWE-306": "a missing check has no expression in the code, and which operations need one is a policy",
    "CWE-294": "a replay takes two calls, and a statement covers one",
    "CWE-400": _ONE_CALL,
    "CWE-770": _ONE_CALL,
})

# How a returned or stored number has to relate to the exact one for a wrapped value to be excluded.
_WRAPAROUND = MappingProxyType({
    "CWE-190": ("=", "≥"),
    "CWE-191": ("=", "≤"),
    **dict.fromkeys((
        "CWE-197", "CWE-681", "CWE-682", "cpp/arithmetic-with-extreme-values", "cpp/bad-addition-overflow-check",
        "cpp/integer-multiplication-cast-to-long", "cpp/integer-overflow-tainted", "cpp/tainted-arithmetic",
        "cpp/uncontrolled-arithmetic"), ("=",)),
})
# Rules about an exception, about how one is handled, or about a program that ends or hangs.
_ABOUT_EXCEPTIONS = frozenset(f"CWE-{number}" for number in (
    248, 390, 391, 392, 393, 394, 395, 396, 397, 400, 404, 405, 431, 455, 460, 544, 600, 606, 617, 636, 674, 696, 703,
    705, 754, 755, 756, 834, 835, 1322))
# Rules about using up memory, time or another resource. A program that stops is then no answer.
_ABOUT_EXHAUSTION = frozenset(f"CWE-{number}" for number in (
    399, 401, 407, 409, 410, 730, *range(770, 777), 779, 789, 799, 833, 920, 1050, 1325, 1333))
_NAMES_NO_FAILURE = ("CWE-20",)
# A check that is said to be missing is not an exception that is said to happen.
_THROWS_NOT = re.compile(r"\b(?:does not|doesn't|did not|didn't|never(?= throws)|fails? to|instead of|rather than) "
                         r"throw(?:s|ing)?\b(?: an?\b)?(?: exceptions?\b)?", re.I)
_EXCEPTION = re.compile(r"\bexceptions?\b|\bthr(?:ow|ew)|\buncaught|\bassert|\bnoexcept\b|std::terminate"
                        r"|\b(?:length|logic|runtime|range|system|overflow|domain)_error\b|\binvalid_argument\b"
                        r"|\bout_of_range\b|\bbad_(?:alloc|array|cast|typeid|function_call|weak_ptr|optional|variant)", re.I)
_ENDS = re.compile(r"\bcrash|\babort|\bpanic|\bhang(?:s|ing)?\b|\bterminat(?:es?|ing|ion)\b|\bexits?\b|\bexhaust"
                   r"|denial[ -]of[ -]service|\bdos\b|infinite loop|unresponsive|\bavailability\b|\bunhandled", re.I)
_PROGRAM = "(?:program|process|server|service|client|daemon|app|application|game)"
_STOPS = re.compile("|".join((
    _ENDS.pattern, r"assert|\bfatal\b|\bhalt|\bquits?\b|\bdie[sd]?\b|\bkill|\brestarts?\b|\bfreez|\bdeadlock",
    r"\bseg(?:mentation )?faults?\b|\bsig(?:segv|abrt|bus|fpe|kill)\b|\bstack overflow|\bout[ -]of[ -]memory\b|\boom\b",
    r"\b(?:resource|memory|cpu|disk|bandwidth)[ -](?:consumption|leak)|\boutages?\b|\bdowntime\b|\bunavailable\b",
    r"\bddos\b|\bden(?:y|ies|ied|ying) (?:of )?(?:the )?service",
    r"\b(?:tak(?:es?|ing)|took|brings?|bringing|brought) (?:\w+ ){1,3}down\b",
    rf"\b{_PROGRAM}s? (?:\w+ )?(?:stops?|stopped|goes down)\b",
    rf"\bstop(?:s|ping)? (?:the |a )?(?:whole )?{_PROGRAM}\b")), re.I)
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
# In practice these do nothing but stop the program, so another way to stop it does not answer them.
_ONLY_STOPS = frozenset({ModelErrorKind.NULL_DEREFERENCE, ModelErrorKind.DIVISION_BY_ZERO})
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


def freeze(claim: Claim, choice: Choice, contract: ComponentContract, manifest: ModelManifest,
           graph: CallGraph) -> FrozenProposition | DeterminationResult:
    """The one proposition the choice stands for, or an undecided result that says what is wrong with it."""
    try:
        return _freeze(claim, choice, contract, manifest, graph)
    except NotRendered as error:
        return undecided(claim, error.reason, error.explanation, subject=error.subject, contract=contract.ref,
                         model=manifest.ref)


def rule_of(claim: Claim) -> str | None:
    """The rule that says what kind of failure is claimed. An alert is judged by its rule alone."""
    return claim.alert.rule_id if claim.alert is not None else claim.cwe


def templates_for(claim: Claim) -> tuple[PropertyTemplate, ...]:
    """The templates that can answer the claim. Raises ``NotRendered`` when none can."""
    rule = rule_of(claim)
    if rule is not None and rule in _NOT_HONEST:
        raise NotRendered(UndecidedReason.RULE_NOT_MAPPED, f"{rule} has no template: {_NOT_HONEST[rule]}", rule)
    hint = claim.hint or hint_for(claim.alert.rule_id if claim.alert is not None else None, claim.cwe)
    if hint is None:
        if rule is not None:
            raise NotRendered(UndecidedReason.RULE_NOT_MAPPED, f"{rule} has no template", rule)
        return tuple(PropertyTemplate)
    if PropertyTemplate.POSTCONDITION in hint.templates:
        return tuple(row for row in hint.templates if row is not PropertyTemplate.NO_UNDEFINED_BEHAVIOR)
    return hint.templates


def _freeze(claim: Claim, choice: Choice, contract: ComponentContract, manifest: ModelManifest,
            graph: CallGraph) -> FrozenProposition:
    _same_snapshot(claim, contract, manifest, graph)
    allowed = templates_for(claim)
    if claim.statement is None and choice.derived_failure is None:
        raise NotRendered(UndecidedReason.NO_CLAIMED_FAILURE,
                          "the claim names no failure, and none was chosen for it in derived_failure")
    if claim.statement is not None and choice.derived_failure is not None:
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          "the claim names its own failure, so derived_failure has to be left out")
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
    if choice.property.may_abort:
        _check_may_abort(claim, choice, kinds)
    function = _function(choice.function_id, contract, manifest, graph)
    versions = read_versions(choice.property, function, contract, manifest)
    questions, others = versions.questions, versions.function_ids[1:]
    for question in questions:
        _check_started(claim, choice, question)
        _check_origin(claim, choice, kinds, question)
    claimed = _claimed_functions(claim, graph)
    covered = {row.key: row for item in versions.function_ids for row in manifest.closure(item)}
    _check_reached(claimed, versions, covered, contract, manifest, graph)
    if choice.property.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR:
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
            ClaimMapping(choice.author, choice.rationale, choice.derived_failure),
            proposition_dependencies(claim, function.function_id, contract, manifest, graph, others), others)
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
    said = _EXCEPTION.search(_THROWS_NOT.sub(" ", text)) or (None if undefined else _ENDS.search(text))
    about = sorted({row for row in (rule, claim.cwe) if row is not None} & _ABOUT_EXCEPTIONS)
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
    """A stop of the program is no proper end when it could be the failure that is claimed, or a part of it.

    An exception may be handled, but a stop always is a crash. So a claim that mentions one is
    refused here, even if only as what follows from a fault in memory: that part of it can be true.
    """
    rule, hint, text = _said(claim, choice)
    said = _EXCEPTION.search(_THROWS_NOT.sub(" ", text)) or _STOPS.search(text)
    about = sorted({row for row in (rule, claim.cwe) if row is not None} & (_ABOUT_EXCEPTIONS | _ABOUT_EXHAUSTION))
    only = sorted(_ONLY_STOPS.intersection(kinds))
    if about:
        why = f"{about[0]} is about exceptions, crashes, exhaustion or denial of service"
    elif hint is not None and PropertyTemplate.BOUNDED_OUTPUT in hint.templates:
        why = f"{rule} is about exhaustion"
    elif claim.statement is None and hint is None:
        why = "the claim names no failure, so it could be about a crash"
    elif said:
        why = f"the claim says {said[0]!r}, so a crash could be part of it"
    elif only:
        why = f"{' and '.join(only)} does harm by stopping the program, so another stop does not answer the claim"
    else:
        return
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


def _said(claim: Claim, choice: Choice) -> tuple[str | None, PropertyHint | None, str]:
    """The rule of the claim, the failure that rule names if it names one, and all words that say what is claimed."""
    alert, rule = claim.alert, rule_of(claim)
    hint = None if rule in _NAMES_NO_FAILURE else hint_for(alert.rule_id if alert is not None else None, claim.cwe)
    return rule, hint, " ".join(filter(None, (
        claim.title, claim.statement, choice.derived_failure, (claim.property_class or "").replace("_", " "),
        *(() if alert is None else (alert.rule_name, alert.rule_id.replace("-", " ").replace("/", " "))))))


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
    """The faults that confirm the claim. A rule that names them leaves nothing to choose."""
    hint = claim.hint or hint_for(claim.alert.rule_id if claim.alert is not None else None, claim.cwe)
    chosen = tuple(sorted(set(choice.claimed_error_kinds)))
    if hint is not None:
        if chosen and set(chosen) != set(hint.error_kinds):
            raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                              f"{hint.basis} reports {', '.join(hint.error_kinds) or 'no fault of the model'}, "
                              f"not {', '.join(chosen)}")
        chosen = tuple(sorted(set(hint.error_kinds)))
    if not chosen and choice.property.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR:
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          "claimed_error_kinds has to name the fault that the claim reports")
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
                                  f"{f', as compiled in {row.unit},' if row.unit else ''}", caller)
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
