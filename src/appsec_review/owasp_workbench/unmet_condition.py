"""A pass whose own limitation says what it still depends on."""
from __future__ import annotations

import re
from collections.abc import Sequence

# Said to the models. An answer that names a condition in `assumptions` is not accepted as a pass.
RULE = (
    "If satisfied holds only when something you were not shown is true, such as a limit that other code enforces, answer "
    "cannot_verify and name that condition in {field}. A limitation may only say what would not change the answer."
)
_SHOWN_CHARS = 300
_ABSENT = re.compile(
    r"\b(?:lacks?|lacking|without|has no|have no|no explicit|missing|does not|do not|never|"
    r"(?:is|are) not(?! (?:shown|given|visible|provided|available|known|supplied)\b))\b[^.;]{0,80}", re.I)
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


def _names_one(text: str) -> bool:
    if _ELSEWHERE.search(text):
        return False
    return bool(_RESTS_ON.search(text) or _UNCHECKED.search(text) or any(
        _SIZE.search(part[0]) and _CHECK.search(part[0]) for part in _ABSENT.finditer(text)))


def gap(limitations: Sequence[str]) -> str | None:
    """Why the limitations of a ``satisfied`` answer are against it: one names a missing limit or an unseen condition.

    It finds only plain wordings. What a model says in other words is what ``RULE`` is for.
    """
    found = next((text for text in limitations if _names_one(text)), None)
    return None if found is None else (
        f"a limitation of this pass names a condition that is not shown to hold: {found[:_SHOWN_CHARS]}")
