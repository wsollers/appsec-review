"""A pass whose own limitation says what it still depends on."""
from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

from appsec_review.line_numbers import line_number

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
    r"no\b(?:(?!\b(?:which|that|where|although|though|while|but|is|are|was|were)\b)[^.;,]){0,60}"
    r"\b(?:is|are|was) (?:needed|required|necessary)\b|(?:does|do) not (?:need|require)\b|"
    r"(?:never|is not|are not|does not|do not)(?: (?:ever|be|go|get|run|grow|become|point|lead|read|write|to|an?|any|the)){0,3} "
    r"(?:out of (?:range|bounds)|exceed\w*|above|larger|greater|overflow\w*|wrap\w*|negative|"
    r"(?:beyond|past|reach\w*)(?![^.;]{0,40}\b(?:check|clamp|guard|validat|enforc|compar|test)))\b", re.I)
_INDEPENDENT = re.compile(r"(?:does|do) not (?:rely|depend)\b|(?:is|are) not (?:relied (?:up)?on|part of)\b", re.I)
_SIZE = re.compile(r"\b(?:bounds?|range|capacity|lengths?|sizes?|overflow|counts?|index|clamp\w*|cap|width limit|MAX_\w+)\b", re.I)
_CHECK = re.compile(r"\b(?:check(?:s|ed|ing)?|clamp\w*|guard\w*|validat\w+|enforce\w*|limit)\b", re.I)
_UNCHECKED = re.compile(r"\b(?:unchecked|unguarded)\b[^.;]{0,40}\b(?:addition|multiplication|arithmetic|index|length|size|count)\b", re.I)
_RESTS_ON = re.compile(
    r"\bis relied (?:up)?on to\b|\brel(?:y|ies) (?:up)?on (?:it|them|this|that) \w+ing\b|"
    r"\bdepends? (?:up)?on [^.;]{0,80}\bbeing\b", re.I)
# The limitation itself says that it is about something else than the question.
_ELSEWHERE = re.compile(
    r"\b(?:outside(?! (?:of )?(?:the |this )?"
    r"(?:retrieved|shown|supplied|provided|given|cited|available|displayed|visible)\b)|"
    r"separate(?:ly)?|unrelated|orthogonal|independent(?:ly)?|affect(?:s|ing) only|neither|nor|"
    r"(?:not|rather than) (?:an? |the )?(?:[\w.-]+ ){0,3}(?:overflow|write|authorization|BOLA|IDOR)|"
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
# "No bounds check is needed if callers clamp the index": the check is not needed only under that condition.
_NOT_NEEDED_IF = re.compile(
    r"\b(?:(?:no|not|never)\b[^.;]*? (?:needed|required|necessary)|unnecessary)\b,? "
    r"(?:only )?(?:if|when|while|where|because|since|(?:as|so) long as|provided(?: that)?|given that)\b(?P<what>.*)", re.I)
_REPEATS = re.compile(r"\b(?:loop|iterat|repeat|continu)\w*\b[^,]*$", re.I)
_ENFORCES = r"(?:check|clamp|bound|enforce|validate|limit|reject|guarantee|establishe?|guard|ensure)(?:e?s|e?d)"
_NOT_HERE = re.compile(r"\b(?:external\w*|elsewhere|not (?:shown|cited|given|provided|established))\b", re.I)
_AT_LINES = re.compile(
    rf"\b(?P<verb>{_ENFORCES})\b(?P<what>(?:(?!\b(?:before|and|or|but|while)\b)[^.;,]){{0,60}}?)"
    r"\blines? (?P<first>\d+)(?:\s*[-\u2013]\s*(?P<last>\d+))?", re.I)
_PART_END = re.compile(r"[,:]|\b(?:and|or|but|while|whereas|because|since|where|although|so|as)\b", re.I)
_BE = re.compile(r"\b(?:is|are|was|were|has been|have been)(?: (?:also|already|first|itself|\w+ly))*\s*$", re.I)
_PRONOUN = re.compile(r"(?:it|this|that|which|they|them|these|those)", re.I)
_QUANTITY = re.compile(r"\b(index|count|length|size)s?\b", re.I)
_FILLER = {"the", "a", "an", "its", "their", "this", "that", "same", "of", "for", "in", "on", "to", "first"}
# A check of something else, or one that does not always come before the use, does not meet the condition.
_WEAK_CHECK = re.compile(
    r"\b(?:pointers?|non-?null|null|nul|empty|only|after(?:wards)?|later|unless|except|if|when|debug|assert\w*|"
    r"part(?:ly|ially)|some(?:times)?|other|another|zero|negative|align\w*|source|branch|once|following|stale|"
    r"incorrect\w*)\b", re.I)


def _rests_on_other_code(clause: str) -> bool:
    """Whether the clause says that the answer holds only under a condition that is not in the shown code."""
    for wording, needed in ((_ASSUMES, None), (_RELIES, _DOING), (_DEPENDS, _OTHER_CODE), (_ONLY_IF, None)):
        found = wording.search(clause)
        if found is None or _DENIED.search(clause[:found.start()]):
            continue
        what = found["what"]
        if wording is _ONLY_IF and "only" not in found[0][:found.start("what") - found.start()].lower() and (
                _REPEATS.search(clause[:found.start()])):
            continue
        if wording is _DEPENDS and not any(kind.search(clause) for kind in (_BOUND_VALUE, _ACCESS)):
            continue
        if _OTHER_CODE.search(what) or needed is not _OTHER_CODE and _BOUND_VALUE.search(what) and (
                needed is None or needed.search(what)):
            return True
    if (found := _NOT_NEEDED_IF.search(clause)) and _OTHER_CODE.search(found["what"]):
        return True
    found = _ASSUMED.search(clause)
    return found is not None and not re.search(r"\b(?:no|not|nothing)\b", found["what"], re.I) and any(
        _OTHER_CODE.search(part) or _SIZE.search(part) for part in (found["what"], found["more"]))


def _clauses(text: str) -> list[tuple[int, int]]:
    ends = [found.span() for found in _CLAUSE_END.finditer(text)]
    return list(zip([0, *(end for _, end in ends)], [*(start for start, _ in ends), len(text)], strict=True))


def _last_part(text: str) -> int:
    """Where the last part of an unfinished sentence starts."""
    return max((found.end() for found in _PART_END.finditer(text)), default=0)


def _limits(text: str) -> bool:
    return bool(_SIZE.search(text) or _ACCESS.search(text))


def _meets(text: str, condition: tuple[int, int], verb: tuple[int, int], what: tuple[int, int] | None) -> bool:
    """Whether the check in ``text`` at ``verb`` is one of what the condition is about.

    ``what`` is what an active verb checks; otherwise it stands before the verb. The check has to name it in no other
    words than the condition does, or by a pronoun directly after the condition, and leave out no size that the
    condition names. Any doubt leaves the condition unmet.
    """
    clauses = _clauses(text)
    own = next(index for index, (start, end) in enumerate(clauses) if start <= verb[0] <= end)
    start, end = clauses[own]
    part = start + _last_part(text[start:verb[0]])
    if _DENIED.search(text[start:verb[0]]) or _WEAK_CHECK.search(text[part:end]):
        return False
    if what is None:
        verb_group = _BE.search(text[part:verb[0]])
        if verb_group is None:
            return False
        checked = text[part:part + verb_group.start()]
    else:
        checked = text[slice(*what)]
        checked = checked[:next((found.start() for found in _PART_END.finditer(checked)), None)]
    known = text[condition[0]:min(condition[1], part) if condition[0] == start else condition[1]]
    needed, named = ({word.lower() for word in _QUANTITY.findall(said)} for said in (known, checked))
    if _PRONOUN.fullmatch(checked.strip()):
        before = (start, part) if text[start:part].strip() else clauses[own - 1] if own else (0, 0)
        said = text[slice(*before)].rstrip(" ,:")
        said = said[_last_part(said):]
        return before[0] == condition[0] and len(needed) < 2 and _limits(said) and not _WEAK_CHECK.search(said)
    words = {word.lower() for word in re.findall(r"\w+", checked)} - _FILLER
    return _limits(checked) and needed <= named and words <= {word.lower() for word in re.findall(r"\w+", known)}


def _shown_as_met(text: str, condition: tuple[int, int], lines: Iterable[Sequence[int]], names: Iterable[str]) -> bool:
    """Whether the text itself says which cited lines or which cited function make sure of the condition."""
    if _NOT_HERE.search(text):
        return False
    for found in _AT_LINES.finditer(text):
        first, last = line_number(found["first"]), line_number(found["last"] or found["first"])
        if any(start <= first and last <= end for start, end in lines) and _meets(
                text, condition, found.span("verb"), None if found["verb"].lower().endswith("ed") else found.span("what")):
            return True
    for name in {name.rpartition("::")[2] for name in names} - {""}:
        for found in re.finditer(rf"\b{re.escape(name)}(?:\(\))? (?:\w+ly )?(?P<verb>{_ENFORCES})\b(?P<what>[^.;]*)", text):
            if _meets(text, condition, found.span("verb"), found.span("what")):
                return True
        for found in re.finditer(rf"\b(?P<verb>{_ENFORCES}) (?:by|in|inside) (?:[\w:]+::)?{re.escape(name)}\b", text):
            if _meets(text, condition, found.span("verb"), None):
                return True
    return False


def _names_missing_check(text: str, start: int) -> bool:
    """Whether what is said to be missing at ``start`` is a check of a size, and not the fault that it prevents."""
    part = _MISSING_PART.match(text, start)[0]
    harmless = _INDEPENDENT.match(part) or _HARMLESS.match(part) and not _OTHER_CODE.search(part)
    return bool(_SIZE.search(part) and _CHECK.search(part) and not harmless)


def _conditions(text: str) -> list[tuple[int, int]]:
    """The clauses that name a missing limit or a condition in code that the answer does not hold."""
    clauses, found = _clauses(text), []
    if not _ELSEWHERE.search(text):
        starts = [match.start() for wording in (_RESTS_ON, _UNCHECKED) for match in wording.finditer(text)]
        starts += [match.start() for match in _MISSING.finditer(text) if _names_missing_check(text, match.start())]
        found = [(start, end) for start, end in clauses if any(start <= place <= end for place in starts)]
    if _POINTER.search(text) and not _limits(text):
        return found
    said = [text[start:end] for start, end in clauses]
    return found + [span for span, clause, after in zip(clauses, said, [*said[1:], ""], strict=True)
                    if span not in found and _rests_on_other_code(clause) and not _ELSEWHERE.search(clause)
                    and not (_REFERS_BACK.match(after) and _ELSEWHERE.search(after))]


def gap(limitations: Sequence[str], lines: Sequence[Sequence[int]] = (), names: Sequence[str] = ()) -> str | None:
    """Why the limitations of a ``satisfied`` or ``not_applicable`` answer are against it.

    One names a missing limit or a condition in code that the answer does not hold. ``lines`` and ``names`` are the
    cited lines and functions: a condition is met if the limitation says that they check just what it is about.
    It finds only plain wordings. What a model says in other words is what ``RULE`` is for.
    """
    found = next((text for text in limitations if any(
        not _shown_as_met(text, condition, lines, names) for condition in _conditions(text))), None)
    return None if found is None else (
        f"a limitation of this answer names a condition that is not shown to hold: {found[:_SHOWN_CHARS]}")
