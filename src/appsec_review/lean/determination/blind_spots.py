"""Failures that no model here can show, so that finding none says nothing about them.

A model reports what goes wrong in the memory and the numbers it describes, and leaves a few things out. A
claim about one of those must not be answered by a proof that the model reports no error. Whether a claim is
about one is decided by its rule, and otherwise by its words. Unclear words count.
"""
from __future__ import annotations

import re

from .claims import Claim, PropertyHint
from .rules import hint_for
from .vocabulary import PropertyTemplate

STACK_ASSUMPTION = "model:stack-depth"

_NAMES_NO_FAILURE = ("CWE-20",)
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


def rule_of(claim: Claim) -> str | None:
    """The rule that says what kind of failure is claimed. An alert is judged by its rule alone."""
    return claim.alert.rule_id if claim.alert is not None else claim.cwe


def hint_of(claim: Claim) -> PropertyHint | None:
    return claim.hint or hint_for(claim.alert.rule_id if claim.alert is not None else None, claim.cwe)


def failure_of(claim: Claim) -> PropertyHint | None:
    """What the rule says that goes wrong, or None if it does not say."""
    return None if rule_of(claim) in _NAMES_NO_FAILURE else hint_for(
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
        if rule is None or rule in _NAMES_NO_FAILURE or (
                failure is not None and PropertyTemplate.BOUNDED_OUTPUT in failure.templates):
            said = said or overflows or maybe
        elif overflows or _UNLIMITED.search(text):
            said = said or maybe
        if said is None:
            return None
        why = f"the claim says {said[0]!r}, so it could be about running out of stack"
    return (f"{why}. The model assumes that the thread has enough stack for every call, so it can neither show this "
            "failure nor rule it out")
