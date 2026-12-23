"""Failures that a model does not show, or not where they matter, so that finding none says little about them.

A model reports what goes wrong in the memory and the numbers it describes, and leaves a few things out. Data
that was never set it reports where it is used, not where it is copied. A claim about one of these must not be
answered by a proof that the model reports no error. Whether a claim is about one is decided by its rule, and
otherwise by its words. Unclear words count. ``about_a_stop`` does the same for a claim that an end of the
program does not answer.
"""
from __future__ import annotations

from collections.abc import Iterable
import re

from .claims import Claim, PropertyHint
from .rules import hint_for
from .vocabulary import ModelErrorKind, PropertyTemplate

STACK_ASSUMPTION = "model:stack-depth"

# Rules that say what is wrong with the input or with an argument, but not what goes wrong then. It can be a wrong
# result only, which a proof that nothing is undefined would not rule out.
NAMES_NO_FAILURE = ("CWE-20", "CWE-685", "CWE-686", "CWE-688")
_ABOUT_STACK = "CWE-674"
_THE = r"(?:(?:the|its|a|this|that|available|whole|entire|call|thread|program|process|native|c|machine) )*"
# Not the stack itself but something on it, or a data structure of that name.
_ON_STACK = r"(?![- ](?:based|allocated|buffers?|arrays?|variables?|objects?|locals?|slots?|elements?|items?|pointers?)\b)"
_USES_STACK = re.compile("|".join((
    r"\brecursion\b|\brecurs(?:e[ds]?|ing)\b|\bcall(?:s|ed|ing)? (?:itself|themselves|each other)\b",
    r"\bnest\w* (?:\w+ ){0,3}(?:depths?|levels?|limits?|deep\w*)\b",
    r"\b(?:depths?|levels?|layers?) of (?:\w+ ){0,2}nest\w*|\bdeep(?:ly|er|est)?[- ](?:\w+[- ]){0,2}nest\w*",
    r"\b(?:un(?:limited|bounded|controlled|checked|restricted)|infinite\w*|endless\w*|excessive\w*|arbitrar\w+"
    r"|extreme\w*|heav\w+|too many|many|thousands of) (?:\w+ ){0,2}nest\w*",
    r"\b(?:call|recursion|parsing|parser|nesting) depth\b",
    r"\bstack[- ](?:space|exhaust\w*|consum\w*|usage|depth|growth|clash\w*|guard|limits?|memory (?:exhaust|consum|us)\w*)\b",
    r"\b(?:exhaust\w*|consum\w+|deplet\w+|bl[oe]w\w*|us(?:es?|ed|ing) up|r[ua]n(?:s|ning)? out of|fill\w* up|grow\w*"
    rf"|exceed\w*|(?:too|so|as) much|(?:not |in)?(?:enough|sufficient)) {_THE}stack\b{_ON_STACK}",
    r"\bstack (?:\w+ ){0,3}(?:exhausted|used up|runs? out|too (?:deep|large|small))\b|\bguard pages?\b")), re.I)
_STACK_OVERFLOW = re.compile(
    rf"\bstack[- ]over(?:flow|r[ua]n)\w*|\bover(?:flow|r[ua]n)\w* {_THE}stack\b{_ON_STACK}", re.I)
_MAY_USE_STACK = re.compile("|".join((
    r"\brecursive(?:ly)?\b(?![ -](?:mutex|lock))",
    r"\bnested (?:\w+ ){0,2}(?:inputs?|json|xml|arrays?|objects?|elements?|messages?|brackets?|parenthes\w+|documents?"
    r"|expressions?|lists?|maps?)\b",
    r"\balloca\b|\bvlas?\b|\bvariable[- ]length arrays?\b",
    r"\b(?:large|huge|big|giant|enormous|oversized) (?:\w+ ){0,2}(?:local|automatic|stack)\b",
    r"\b(?:large|huge|big|giant|enormous|oversized) (?:\w+ ){1,4}on the stack\b")), re.I)
_UNLIMITED = re.compile(
    r"\bun(?:limited|bounded|controlled|restricted|constrained)\b|\binfinite\w*|\bendless\w*|\bexcessive\w*"
    r"|\btoo (?:deep\w*|large|big|many|much)\b|\b(?:without|no|missing) (?:\w+ ){0,3}(?:limits?|bounds?)\b", re.I)

# Rules about data that was never set.
_ABOUT_UNSET = frozenset({"CWE-456", "CWE-457", "CWE-824", "CWE-908", "CWE-909",
                          "cpp/conditionally-uninitialized-variable", "cpp/uninitialized-local"})
_HOW = (r"(?:(?:be|been|being|get|gets|fully|properly|correctly|always|ever|yet|completely|entirely|explicitly|first|"
        r"necessarily|all|actually|otherwise|previously|even|itself|securely|safely|the|its|this|that|any|every) )*")
_SET = r"(?:initiali[sz]\w*|zero(?:e[ds]|ing)?|clear(?:s|ed|ing)?|fill(?:s|ed|ing)?|populat\w+|assign(?:s|ed|ing)?|memset)"
_UNSET = re.compile("|".join((
    r"\b(?:un|non)-?init\w*|\bun-?(?:set|written|filled|assigned|populated|zeroed|cleared)\b",
    rf"(?:\bnot|\bnever|\bcannot|n't) {_HOW}(?:{_SET}|written|writes?|set)\b",
    rf"\b(?:without|fail(?:s|ed|ing)? to|forg[eo]t(?:s|ting)? to|omit\w*|skip\w*) {_HOW}(?:{_SET}|sett?(?:ing)?|writ(?:e|ing))\b",
    r"\b(?:before|no|missing|lack\w*|incomplete|partial(?:ly)?) (?:\w+ ){0,3}(?:initiali[sz]\w*|zeroing|memset)\b")), re.I)
# Memory that was released is called these things as well, and any use of it is an error.
_GARBAGE = re.compile(r"\bgarbage\b|\bindeterminate\b|\bundefined (?:values?|bytes?|contents?|data|memory)\b", re.I)
# Data from an earlier use was set once, so being set does not tell it from the right data.
_LEFT_OVER = re.compile("|".join((
    r"\b(?:stale|left-?over|residual) (?:(?!pointer|reference|iterator|handle)\w+ ){0,2}"
    r"(?:data|bytes?|memory|contents?|stack|heap|values?)\b",
    r"\b(?:previous|earlier|prior) (?:\w+(?:'s|')? ){0,2}(?:data|bytes?|memory|contents?|payload)\b",
    r"\b(?:from|of) (?:the |an? )?(?:previous|earlier|prior|last) (?:\w+ )?(?:packet|datagram|request|message|call|"
    r"connection|session|client|user|player|allocation|frame)s?\b")), re.I)
# Rules about an exception, about how one is handled, or about a program that ends or hangs.
ABOUT_EXCEPTIONS = frozenset(f"CWE-{number}" for number in (
    248, 390, 391, 392, 393, 394, 395, 396, 397, 400, 404, 405, 431, 455, 460, 544, 600, 606, 617, 636, 674, 696, 703,
    705, 754, 755, 756, 834, 835, 1322))
# Rules about using up memory, time or another resource. A program that stops is then no answer.
_ABOUT_EXHAUSTION = frozenset(f"CWE-{number}" for number in (
    399, 401, 407, 409, 410, 730, *range(770, 777), 779, 789, 799, 833, 920, 1050, 1325, 1333))
# A check that is said to be missing is not an exception that is said to happen.
THROWS_NOT = re.compile(r"\b(?:does not|doesn't|did not|didn't|never(?= throws)|fails? to|instead of|rather than) "
                         r"throw(?:s|ing)?\b(?: an?\b)?(?: exceptions?\b)?", re.I)
EXCEPTION = re.compile(r"\bexceptions?\b|\bthr(?:ow|ew)|\buncaught|\bassert|\bnoexcept\b|std::terminate"
                        r"|\b(?:length|logic|runtime|range|system|overflow|domain)_error\b|\binvalid_argument\b"
                        r"|\bout_of_range\b|\bbad_(?:alloc|array|cast|typeid|function_call|weak_ptr|optional|variant)", re.I)
ENDS = re.compile(r"\bcrash|\babort|\bpanic|\bhang(?:s|ing)?\b|\bterminat(?:es?|ing|ion)\b|\bexits?\b|\bexhaust"
                   r"|denial[ -]of[ -]service|\bdos\b|infinite loop|unresponsive|\bavailability\b|\bunhandled", re.I)
_PROGRAM = "(?:program|process|server|service|client|daemon|app|application|game)"
_STOPS = re.compile("|".join((
    ENDS.pattern, r"assert|\bfatal\b|\bhalt|\bquits?\b|\bdie[sd]?\b|\bkill|\brestarts?\b|\bfreez|\bdeadlock",
    r"\bseg(?:mentation )?faults?\b|\bsig(?:segv|abrt|bus|fpe|kill)\b|\bstack overflow|\bout[ -]of[ -]memory\b|\boom\b",
    r"\b(?:resource|memory|cpu|disk|bandwidth)[ -](?:consumption|leak)|\boutages?\b|\bdowntime\b|\bunavailable\b",
    r"\bddos\b|\bden(?:y|ies|ied|ying) (?:of )?(?:the )?service",
    r"\b(?:tak(?:es?|ing)|took|brings?|bringing|brought) (?:\w+ ){1,3}down\b",
    rf"\b{_PROGRAM}s? (?:\w+ )?(?:stops?|stopped|goes down)\b",
    rf"\bstop(?:s|ping)? (?:the |a )?(?:whole )?{_PROGRAM}\b")), re.I)
# In practice these do nothing but stop the program, so another way to stop it does not answer them.
_ONLY_STOPS = frozenset({ModelErrorKind.NULL_DEREFERENCE, ModelErrorKind.DIVISION_BY_ZERO})


def rule_of(claim: Claim) -> str | None:
    """The rule that says what kind of failure is claimed. An alert is judged by its rule alone."""
    return claim.alert.rule_id if claim.alert is not None else claim.cwe


def hint_of(claim: Claim) -> PropertyHint | None:
    return claim.hint or hint_for(claim.alert.rule_id if claim.alert is not None else None, claim.cwe)


def failure_of(claim: Claim) -> PropertyHint | None:
    """What the rule says that goes wrong, or None if it does not say."""
    return None if rule_of(claim) in NAMES_NO_FAILURE else hint_for(
        claim.alert.rule_id if claim.alert is not None else None, claim.cwe)


def words_of(claim: Claim, derived_failure: str | None = None) -> str:
    """All words that say what is claimed."""
    alert = claim.alert
    return " ".join(filter(None, (
        claim.title, claim.statement, derived_failure, (claim.property_class or "").replace("_", " "),
        *(() if alert is None else (alert.rule_name, alert.rule_id.replace("-", " ").replace("/", " "))))))


def out_of_stack(claim: Claim, derived_failure: str | None = None) -> str | None:
    """Why the claim is or could be about running out of stack, or None. Every model assumes enough stack.

    ``Stack overflow`` often means a buffer on the stack that overflows. A rule that names a failure settles
    which one is meant, unless the claim also speaks of recursion or of something large on the stack.
    """
    rule = rule_of(claim)
    if _ABOUT_STACK in (rule, claim.cwe):
        why = f"{_ABOUT_STACK} is about recursion without a limit"
    else:
        text = words_of(claim, derived_failure)
        said, overflows, maybe = (row.search(text) for row in (_USES_STACK, _STACK_OVERFLOW, _MAY_USE_STACK))
        failure = hint_of(claim)
        if failure_of(claim) is None or (
                failure is not None and PropertyTemplate.BOUNDED_OUTPUT in failure.templates):
            said = said or overflows or maybe
        elif overflows or _UNLIMITED.search(text):
            said = said or maybe
        if said is None:
            return None
        why = f"the claim says {said[0]!r}, so it could be about running out of stack"
    return (f"{why}. The model assumes that the thread has enough stack for every call, so it can neither show this "
            "failure nor rule it out")


def why_unset(claim: Claim, derived_failure: str | None = None, kinds: Iterable[ModelErrorKind] = ()) -> str | None:
    """What makes the claim one about data that was never set, or None. ``kinds`` are the faults it is taken to report."""
    return _why_unset(claim, derived_failure) or (
        "the claim is taken to report data that was never set" if ModelErrorKind.UNINITIALIZED_READ in kinds else None)


def _why_unset(claim: Claim, derived_failure: str | None) -> str | None:
    rule = rule_of(claim)
    if claim.alert is not None and hint_of(claim) is None and rule not in _ABOUT_UNSET:
        return None
    if about := sorted({row for row in (rule, claim.cwe) if row is not None} & _ABOUT_UNSET):
        return f"{about[0]} is about data that was never set"
    text = words_of(claim, derived_failure)
    said = _UNSET.search(text) or (None if _is_about_released(claim) else _GARBAGE.search(text))
    return None if said is None else f"the claim says {said[0]!r}, so it could be about data that was never set"


def why_left_over(claim: Claim, derived_failure: str | None = None) -> str | None:
    """What makes the claim one about data that an earlier use left in memory, or None."""
    said = None if _is_about_released(claim) else _LEFT_OVER.search(words_of(claim, derived_failure))
    return None if said is None else (
        f"the claim says {said[0]!r}, so it could be about data that an earlier use left there")


def _is_about_released(claim: Claim) -> bool:
    hint = hint_of(claim)
    return hint is not None and bool({ModelErrorKind.DANGLING_POINTER, ModelErrorKind.INVALID_FREE} & {*hint.error_kinds})


def about_a_stop(claim: Claim, kinds: Iterable[ModelErrorKind], derived_failure: str | None = None) -> str | None:
    """Why a stop of the program could be the failure that is claimed, or a part of it. None if it is not.

    An exception may be handled, but a stop always is a crash. So a claim that mentions one counts, even
    if only as what follows from a fault in memory: that part of it can be true. ``kinds`` are the faults
    that confirm the claim.
    """
    rule, hint, text = rule_of(claim), failure_of(claim), words_of(claim, derived_failure)
    said = EXCEPTION.search(THROWS_NOT.sub(" ", text)) or _STOPS.search(text)
    about = sorted({row for row in (rule, claim.cwe) if row is not None} & (ABOUT_EXCEPTIONS | _ABOUT_EXHAUSTION))
    only = sorted(_ONLY_STOPS.intersection(kinds))
    if about:
        return f"{about[0]} is about exceptions, crashes, exhaustion or denial of service"
    if hint is not None and PropertyTemplate.BOUNDED_OUTPUT in hint.templates:
        return f"{rule} is about exhaustion"
    if claim.statement is None and hint is None:
        return "the claim names no failure, so it could be about a crash"
    if said:
        return f"the claim says {said[0]!r}, so a crash could be part of it"
    if only:
        return f"{' and '.join(only)} does harm by stopping the program, so another stop does not answer the claim"
    return None
