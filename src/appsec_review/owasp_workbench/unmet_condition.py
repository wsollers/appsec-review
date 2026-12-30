"""A pass whose own limitation says what it still depends on."""
from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

# Said to the models. An answer that names a condition in `assumptions` is not accepted as a pass.
RULE = (
    "If satisfied holds only when something you were not shown is true, such as a limit that other code enforces, answer "
    "cannot_verify and name that condition in {field}. A limitation may only say what would not change the answer."
)
_SHOWN_CHARS = 300
_MISSING = re.compile(
    r"\b(?:lacks?|lacking|without|has no|have no|no explicit|missing|does not|do not|never|"
    r"(?:is|are) not(?! (?:shown|given|visible|provided|available|known|supplied)\b))\b", re.I)
_MISSING_PART = re.compile(r"[^.;]{0,95}")
# "No explicit overflow check is needed", "is never out of range": what is absent here is the fault, not the check.
_HARMLESS = re.compile(
    r"(?:no|without)\b[^.;]{0,60}\b(?:is|are|was) (?:needed|required|necessary)\b|"
    r"(?:does|do) not (?:need|require|rely|depend)\b|"
    r"(?:never|is not|are not|does not|do not)\b(?:(?!check|valid|clamp|guard|enforc|limit|compar|test)[^.;]){0,30}?"
    r"\b(?:out of (?:range|bounds)|exceed\w*|above|beyond|past|larger|greater|overflow\w*|wrap\w*|negative|reach\w*)\b", re.I)
_SIZE = re.compile(r"\b(?:bounds?|range|capacity|lengths?|sizes?|overflow|counts?|index|clamp\w*|cap|width limit|MAX_\w+)\b", re.I)
_CHECK = re.compile(r"\b(?:check(?:s|ed|ing)?|clamp\w*|guard\w*|validat\w+|enforce\w*|limit)\b", re.I)
_UNCHECKED = re.compile(r"\b(?:unchecked|unguarded)\b[^.;]{0,40}\b(?:addition|multiplication|arithmetic|index|length|size|count)\b", re.I)
_RESTS_ON = re.compile(
    r"\bis relied (?:up)?on to\b|\brel(?:y|ies) (?:up)?on (?:it|them|this|that) \w+ing\b|"
    r"\bdepends? (?:up)?on [^.;]{0,80}\bbeing\b", re.I)
# The limitation itself says that it is about something else than the question.
_ELSEWHERE = re.compile(
    r"\b(?:outside|separate(?:ly)?|unrelated|orthogonal|independent(?:ly)?|affect(?:s|ing) only|neither|nor|"
    r"not (?:an? |the )?(?:[\w-]+ ){0,3}(?:overflow|write|authorization)|"
    r"(?:does|do) not (?:affect|change|depend))\b", re.I)
_CLAUSE_END = re.compile(r";|\.(?:\s|$)")
_REFERS_BACK = re.compile(r"\s*(?:this|that|it|which)\b", re.I)
_DENIED = re.compile(r"(?:\b(?:not|never|no longer|neither|nor|without)|n't)(?: \w+){0,2} ?$", re.I)
# Code that the answer does not hold; a caller that it calls exact, cited or shown is not such code.
_OTHER_CODE = re.compile(
    r"(?<!exact )(?<!cited )(?<!shown )(?<!listed )(?<!both )"
    r"\b(?:callers?|call sites?|upstream|elsewhere|external\w*|dispatchers?|clients?|senders?)\b", re.I)
_BOUND_VALUE = re.compile(
    rf"{_SIZE.pattern}|{_CHECK.pattern}|\b(?:bounded|bounding|limited|sanitiz\w+|in[- ]range)\b|"
    r"\bvalid(?:ity)?\b(?![^.;]{0,20}(?:null|pointer|string))", re.I)
_ACCESS = re.compile(r"\b(?:authori[sz]\w*|permission\w*|ownership|entitle\w*|access|privilege\w*)\b", re.I)
# That a pointer is not null and that a string ends is what every such function expects, not a limit that it lacks.
_POINTER = re.compile(r"\b(?:non-?null|null|nul)\b", re.I)
_ASSUMES = re.compile(r"\bassum(?:es?|ing)\b(?! (?:nothing|no)\b)(?P<what>.*)", re.I)
_ASSUMED = re.compile(r"(?P<what>.*)\b(?:is|are) assumed\b(?P<more>.*)", re.I)
_RELIES = re.compile(r"\brel(?:y|ies|ying)(?: \w+ly)? (?:up)?on\b(?P<what>.*)", re.I)
_DOING = re.compile(r"\b(?!(?:\w*string|during|nothing|building|existing|following|missing|logging|remaining)\b)\w+ing\b", re.I)
_DEPENDS = re.compile(r"\bdepends? (?:\w+ly )?(?:up)?on\b(?P<what>.*)", re.I)
_ONLY_IF = re.compile(
    r"\b(?:(?:provided|providing) that|(?:as|so) long as|(?:holds?|satisfied|safe|bounded|sound|valid|correct|met|true|"
    r"sufficient|fits?|in (?:bounds|range))\b,? only (?:if|when|while|where))\b(?P<what>.*)", re.I)
_REPEATS = re.compile(r"\b(?:loop|iterat|repeat|continu)\w*\b[^,]*$", re.I)
_ENFORCES = r"(?:check|clamp|bound|enforce|validate|limit|reject|guarantee|establishe?|guard|ensure)(?:e?s|e?d)"
_NOT_HERE = re.compile(r"\b(?:external\w*|elsewhere|not (?:shown|cited|given|provided|established))\b", re.I)
_AT_LINES = re.compile(rf"\b{_ENFORCES}\b[^.;]{{0,60}}?\blines? (?P<first>\d+)(?:\s*[-\u2013]\s*(?P<last>\d+))?", re.I)


def _rests_on_other_code(clause: str) -> bool:
    """Whether the clause says that the answer holds only under a condition that is not in the shown code."""
    for wording, needed in ((_ASSUMES, None), (_RELIES, _DOING), (_DEPENDS, _OTHER_CODE), (_ONLY_IF, None)):
        found = wording.search(clause)
        if found is None or _DENIED.search(clause[:found.start()]):
            continue
        what = found["what"]
        if wording is _ONLY_IF and _REPEATS.search(clause[:found.start()]):
            continue
        if wording is _DEPENDS and not any(kind.search(clause) for kind in (_BOUND_VALUE, _ACCESS)):
            continue
        if _OTHER_CODE.search(what) or needed is not _OTHER_CODE and _BOUND_VALUE.search(what) and (
                needed is None or needed.search(what)):
            return True
    found = _ASSUMED.search(clause)
    return found is not None and not re.search(r"\b(?:no|not|nothing)\b", found["what"], re.I) and any(
        _OTHER_CODE.search(part) or _SIZE.search(part) for part in (found["what"], found["more"]))


def _shown_as_met(text: str, lines: Iterable[Sequence[int]], names: Iterable[str]) -> bool:
    """Whether the text itself says which cited lines or which cited function make sure of the condition."""
    if _NOT_HERE.search(text):
        return False
    for found in _AT_LINES.finditer(text):
        # int() refuses thousands of digits; no file has a line number of more than twelve.
        first, last = int(found["first"][:12]), int((found["last"] or found["first"])[:12])
        if not _DENIED.search(text[:found.start()]) and any(start <= first and last <= end for start, end in lines):
            return True
    for name in {name.rpartition("::")[2] for name in names} - {""}:
        for found in re.finditer(rf"\b{re.escape(name)}(?:\(\))? (?:\w+ly )?{_ENFORCES}\b|"
                                 rf"\b{_ENFORCES} (?:by|in|inside) (?:[\w:]+::)?{re.escape(name)}\b", text):
            if not _DENIED.search(text[:found.start()]):
                return True
    return False


def _names_one(text: str) -> bool:
    if not _ELSEWHERE.search(text) and (
            _RESTS_ON.search(text) or _UNCHECKED.search(text) or any(
                _SIZE.search(part) and _CHECK.search(part) for found in _MISSING.finditer(text)
                if not _HARMLESS.match(text, found.start())
                for part in (_MISSING_PART.match(text, found.start())[0],))):
        return True
    if _POINTER.search(text) and not _SIZE.search(text) and not _ACCESS.search(text):
        return False
    clauses = _CLAUSE_END.split(text)
    return any(_rests_on_other_code(clause) and not _ELSEWHERE.search(clause)
               and not (_REFERS_BACK.match(after) and _ELSEWHERE.search(after))
               for clause, after in zip(clauses, [*clauses[1:], ""], strict=True))


def gap(limitations: Sequence[str], lines: Sequence[Sequence[int]] = (), names: Sequence[str] = ()) -> str | None:
    """Why the limitations of a ``satisfied`` or ``not_applicable`` answer are against it.

    One names a missing limit or a condition in code that the answer does not hold. ``lines`` and ``names`` are the
    cited lines and functions: a condition that the limitation places there as enforced is met. It finds only plain
    wordings. What a model says in other words is what ``RULE`` is for.
    """
    found = next((text for text in limitations if _names_one(text) and not _shown_as_met(text, lines, names)), None)
    return None if found is None else (
        f"a limitation of this answer names a condition that is not shown to hold: {found[:_SHOWN_CHARS]}")
