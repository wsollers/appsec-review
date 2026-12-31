"""A pass whose own limitation says what it still depends on."""
from __future__ import annotations

import re
from collections.abc import Iterable

# Said to the models. An answer that names a condition in `assumptions` is not accepted as a pass.
RULE = (
    "If satisfied holds only when something you were not shown is true, such as a limit that other code enforces, answer "
    "cannot_verify and name that condition in {field}. A limitation may only say what would not change the answer."
)
_SHOWN_CHARS = 300
_MISSING = re.compile(
    r"\b(?:no|not|never|none|neither|nor|without|lacks?|lacking|missing|absent|cannot|unable|unvalidated)\b|n['\u2019]t\b", re.I)
_MISSING_PART = re.compile(r"[^.;]{0,95}")
# Said of a check that stands before these words: "The bounds check is not part of the shown code."
_NOT_SEEN = re.compile(
    r"\bnot (?:\w+ )?(?:shown|given|visible|provided|available|known|supplied|included|retrieved|cited|established|confirmed|"
    r"verified|proven|part of|in the)\b|\bcan(?:not| not|'t)\b|\bunable\b|\bunshown\b|\b(?:is|are) (?:unknown|unclear|absent|missing)\b", re.I)
_SIZE = re.compile(r"\b(?:bounds?|range|capacity|lengths?|sizes?|overflow|counts?|index|clamp\w*|cap|width limit|MAX_\w+)\b", re.I)
_CHECK = re.compile(r"\b(?:check(?:s|ed|ing)?|clamp\w*|guard\w*|validat\w+|enforce\w*|limit)\b", re.I)
_UNCHECKED = re.compile(r"\b(?:unchecked|unguarded)\b[^.;]{0,40}\b(?:addition|multiplication|arithmetic|index|length|size|count)\b", re.I)
_RESTS_ON = re.compile(
    r"\bis relied (?:up)?on to\b|\brel(?:y|ies) (?:up)?on (?:it|them|this|that) \w+ing\b|"
    r"\bdepends? (?:up)?on [^.;]{0,80}\bbeing\b", re.I)
_OTHER_CODE = re.compile(
    r"\b(?:callers?|call sites?|upstream|elsewhere|external\w*|dispatchers?|clients?|senders?)\b", re.I)
_BOUND_VALUE = re.compile(
    rf"{_SIZE.pattern}|{_CHECK.pattern}|\b(?:bounded|bounding|limited|sanitiz\w+|in[- ]range)\b|"
    r"\bvalid(?:ity)?\b(?![^.;]{0,20}(?:null|pointer|string))", re.I)
_ACCESS = re.compile(r"\b(?:authori[sz]\w*|permission\w*|ownership|entitle\w*|access|privilege\w*)\b", re.I)
_ASSUMES = re.compile(r"\bassum(?:es?|ing)\b(?P<what>.*)", re.I)
_ASSUMED = re.compile(r"\b(?:is|are) assumed\b", re.I)
_RELIES = re.compile(r"\brel(?:y|ies|ying)(?: \w+ly)? (?:up)?on\b(?P<what>.*)", re.I)
_DOING = re.compile(r"\b(?!(?:\w*string|during|nothing|building|existing|following|missing|logging|remaining)\b)\w+ing\b", re.I)
_DEPENDS = re.compile(r"\bdepends? (?:\w+ly )?(?:up)?on\b(?P<what>.*)", re.I)
_ONLY_IF = re.compile(
    r"(?<![-\w])(?:provided|providing|(?:as|so) long as|unless|only (?:if|when|while|where|because))\b(?P<what>.*)", re.I)
# "No bounds check is needed if callers clamp the index": the check is not needed only under that condition.
_NOT_NEEDED = re.compile(r"\b(?:(?:no|not|never)\b[^.;]*? (?:needed|required|necessary)|unnecessary)\b", re.I)
# A sentence with one of these words does not say plainly that something holds.
DOUBT = re.compile(
    r"\b(?:no|not|never|none|nor|neither|nothing|nobody|nowhere|without|cannot|unable|fail\w*|lack\w*|missing|absent|un(?:known|clear|"
    r"shown|seen|verified|confirmed|proven|less|til|checked|bounded)|if|when\w*|while|where\w*|once|provided|providing|assum\w*|suppos\w*|"
    r"presum\w*|expect\w*|intend\w*|believ\w*|trust\w*|rel(?:y|ies|ying)|depend\w*|requir\w*|need\w*|must|should|would|could|might|may|"
    r"likely|probabl\w*|possibl\w*|perhaps|maybe|seem\w*|appear\w*|suggest\w*|claim\w*|only|except\w*|but|yet|although|though|however|"
    r"otherwise|rather|instead|than|as long as|doubt\w*|question\w*|false|wrong\w*|incorrect\w*|almost|nearly|usually|normally|"
    r"typically|mostly|partly|sometimes)\b|n['\u2019]t\b|\?", re.I)
_CLAUSE_END = re.compile(r";|\.(?:\s|$)")


def clauses(text: str) -> list[str]:
    return [clause for clause in _CLAUSE_END.split(text) if clause.strip()]


def _names_missing_check(clause: str) -> bool:
    return any(_SIZE.search(part) and _CHECK.search(part) for part in (
        _MISSING_PART.match(clause, found.start())[0] for found in _MISSING.finditer(clause)))


def _names_condition(clause: str) -> bool:
    """Whether the clause names an unchecked size, or a condition in code that the answer does not hold."""
    if _RESTS_ON.search(clause) or _UNCHECKED.search(clause):
        return True
    if (_NOT_SEEN.search(clause) or _NOT_NEEDED.search(clause)) and _SIZE.search(clause) and _CHECK.search(clause):
        return True
    for wording, needed in ((_ASSUMES, None), (_RELIES, _DOING), (_ONLY_IF, None)):
        if (found := wording.search(clause)) and (_OTHER_CODE.search(found["what"]) or _BOUND_VALUE.search(found["what"]) and (
                needed is None or needed.search(found["what"]))):
            return True
    if (found := _DEPENDS.search(clause)) and _OTHER_CODE.search(found["what"]) and (
            _BOUND_VALUE.search(clause) or _ACCESS.search(clause)):
        return True
    return bool(_ASSUMED.search(clause) and (_OTHER_CODE.search(clause) or _SIZE.search(clause)))


def gap(limitations: Iterable[str], rationale: str = "") -> str | None:
    """Why the limitations of a ``satisfied`` or ``not_applicable`` answer are against it.

    One names a missing limit or a condition in code that the answer does not hold. That the same sentence plays it down
    counts for nothing: whether a condition is met, or beside the question, can't be told from the words. It finds only plain
    wordings. What a model says in other words is what ``RULE`` is for.

    A model can also write such a condition into its ``rationale``. There a missing check alone is no condition: "no loop
    checks a count here" is how an answer explains that the question does not apply.
    """
    for text in limitations:
        if any(_names_condition(clause) or _names_missing_check(clause) for clause in clauses(text)):
            return f"a limitation of this answer names a condition that is not shown to hold: {text[:_SHOWN_CHARS]}"
    found = next(filter(_names_condition, clauses(rationale)), None)
    return None if found is None else (
        f"the rationale of this answer names a condition that is not shown to hold: {found.strip()[:_SHOWN_CHARS]}")
