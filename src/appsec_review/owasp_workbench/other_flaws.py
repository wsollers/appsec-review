"""A flaw that an answer mentions besides the question it was asked.

A model that is asked about one operation sometimes writes in a limitation that the same code has another flaw. Such a
note must not get lost, and nobody has checked it: it becomes a finding "to be checked". A flaw of just the kind that
the control is about, in the asked function itself, also keeps the answer from being accepted as a pass.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from .standards import digest
from .unmet_condition import clauses

FIELD = "other_flaws"
NULL, LEAK, HANG, FREED, BOUNDS, ARITHMETIC, ACCESS, INPUT = (
    "null", "leak", "hang", "freed", "bounds", "arithmetic", "access", "input")
# Worth a lead of its own. The rest is kept with the answer: what every function expects of its pointers is no lead.
LEADS = frozenset({FREED, BOUNDS, ARITHMETIC, ACCESS, INPUT})
SAME_KIND = {"V1.4.1": BOUNDS, "V1.4.2": ARITHMETIC, "V1.4.3": FREED, "V8.2.2": ACCESS}
GAP = "a limitation of this answer reports a flaw of the asked kind in the asked function: "
UNREAD_GAP = "a limitation of this answer speaks of a flaw, and it is not clear that it means something else: "
_SHOWN_CHARS = 300
_CHECK = r"(?:check\w*|validat\w*|verif\w*|guard\w*)"
_KINDS = (
    (NULL, re.compile(
        r"\bnull(?:-pointer| pointer)?[ -]deref\w*|\bnull[ -]?check\w*|\bdereferenc\w+ null\b|\bnull(?:ness)?\b[^.;]{0,60}\bdereferenc", re.I)),
    (LEAK, re.compile(r"\b(?:memory leak|leaks?|leaked)\b", re.I)),
    (HANG, re.compile(r"\b(?:DoS|indefinitely|infinite(?:ly)? loop|loop termination)\b", re.I)),
    (FREED, re.compile(r"\b(?:use[- ]after[- ]free|UAF|double[- ](?:free|delete)\w*|dangling)\b", re.I)),
    (ARITHMETIC, re.compile(
        rf"\b(?:without|no|lacks?|missing)\b[^.;,]{{0,50}}\boverflow[- ]{_CHECK}|\bnot (?:overflow|wrap)[- ]checked|"
        r"\b(?:addition|multiplication|arithmetic|integer|unsigned|signed|size_t|u?int\d*(?:_t)?)\b[^.;,]{0,30}\boverflow|"
        r"\bwrap(?:s|around)?\b|\bunderflow\w*", re.I)),
    (BOUNDS, re.compile(
        r"\bout[- ]of[- ]bounds\b|\bover-?(?:runs?|reads?|writes?)\b|\bpast (?:the|its) end\b|"
        rf"(?<!non-)\boverflow(?:s|ed)?\b(?! (?:loop|behaviou?r|handling|protection|finding|{_CHECK}))|"
        rf"\b(?:without|no|lacks?|missing)\b[^.;,]{{0,30}}\b(?:bounds?|range|capacity)[- ]{_CHECK}|"
        r"\bunchecked (?:array )?ind(?:ex|ices)\b|\btoo (?:many|much|far)\b|\boff[- ]by[- ]one\b", re.I)),
    (ACCESS, re.compile(
        rf"\b(?:without|no|lacks?|missing)\b[^.;,]{{0,40}}\b(?:owner\w*|permission\w*|authori[sz]ation|entitlement|access)\b"
        rf"[^.;,]{{0,20}}{_CHECK}|\bbypass\w*\b[^.;,]{{0,30}}\b(?:owner|permission|authori[sz]|entitle|access)", re.I)),
    (INPUT, re.compile(rf"\bmissing (?:input[- ])?validation\b|\binput-validation\b|\bwithout (?:(?!null)[^.;,]){{0,50}}\b{_CHECK}", re.I)),
)
# What the flaw is told apart from: "rather than a buffer overflow", "outside the copy-capacity question".
_COMPARED = re.compile(
    r"\brather than\b[^.;,)]*|\b(?:is |are |, )?not (?:an? |the )?(?:[\w.-]+ ){0,3}(?:overflow(?![- ]check)|BOLA|IDOR|auth\w*|write)\b[^.;,)]*|"
    r"\b(?:outside|separate(?:ly)? from|unrelated to|distinct from|besides|independent of)\b[^.;,):]*", re.I)
_BESIDES = re.compile(
    r"\b(?:rather than|outside(?! (?:of )?(?:the |this )?(?:reviewed|retrieved|shown|supplied|provided|given|cited|"
    r"available|displayed|visible)\b)|separate(?:ly)?|unrelated|distinct|besides|"
    r"not (?:an? |the )?(?:[\w.-]+ ){0,3}(?:overflow(?![- ]check)|BOLA|IDOR|auth\w*|write))\b", re.I)
_DENIED = re.compile(
    r"\b(?:can(?:not| ?not|'t)|never|nor|neither|(?:do|does|did|is|are|will|would)(?: not|n't)|no|without|not|prevent\w*|"
    r"avoid\w*|impossible)\b(?! only)[^.;,(]{0,40}$", re.I)
_ABSENT = re.compile(r"\s*(?:without|no|lacks?|missing|not|null|unchecked)\b", re.I)
# The author says that it cannot happen.
_NOT_REAL = re.compile(r"\b(?:unreachable|impossible|theoretical(?:ly)?)\b", re.I)
_OURS = ("The independent reviewer did not confirm", "of these long files", "the finding also cites")
_NAMED_CODE = re.compile(r"\b((?:[A-Za-z_]\w*::)*~?[A-Za-z_]\w*)(?:\(\))? \([\w./\\-]+\.\w+:\d|\b((?:[A-Za-z_]\w*::)+~?[A-Za-z_]\w*)\b|"
                         r"\b(?:callee|caller) ((?:[A-Za-z_]\w*::)*~?[A-Za-z_]\w*)")


def kinds(text: str) -> frozenset[str]:
    """What kinds of flaw the text says there are, leaving out the ones it only compares with or rules out.

    This finds what is worth a finding of its own. That a text rules a flaw out carries no pass: see ``gap``.
    """
    if text.startswith(_OURS) or _NOT_REAL.search(text):
        return frozenset()
    return _spoken_of(_COMPARED.sub(" ", text), lambda said, found: bool(
        _ABSENT.match(found[0]) or not _DENIED.search(said[:found.start()])))


def _spoken_of(said: str, counts: Callable[[str, re.Match[str]], bool] = lambda *_: True) -> frozenset[str]:
    found = set()
    for kind, wording in _KINDS:
        spans = [match.span() for match in wording.finditer(said) if counts(said, match)]
        if spans:
            found.add(kind)
        for start, end in spans if kind == ARITHMETIC else ():  # "Integer overflow" is no overflow of a buffer.
            said = said[:start] + "#" * (end - start) + said[end:]
    return frozenset(found)


def _elsewhere(text: str, name: str) -> bool:
    """Whether the text names another function than the asked one as the place of the flaw."""
    named = {next(filter(None, groups)).rpartition("::")[2] for groups in _NAMED_CODE.findall(text)}
    return bool(named) and name.rpartition("::")[2] not in named


def of_asked_kind(control: str, text: str) -> bool:
    """Whether the text speaks of a flaw of the kind that ``control`` is about, whatever it says of it.

    "Not a buffer overflow", "cannot overflow" and "in another function" are the words of the model whose pass is judged.
    """
    kind = SAME_KIND.get(control.rpartition(":")[2])
    return kind is not None and not text.startswith(_OURS) and any(
        kind in _spoken_of(clause) for clause in clauses(text))


def gap(control: str, limitations: Iterable[str]) -> str | None:
    """Why a pass with these limitations is not accepted: one speaks of a flaw of the asked kind, or of another one that
    does not become a finding, so that it would be lost."""
    for text in limitations:
        if of_asked_kind(control, text):
            return GAP + text[:_SHOWN_CHARS]
        if not text.startswith(_OURS) and not (kinds(text) and _BESIDES.search(text)) and any(
                _spoken_of(clause) & LEADS for clause in clauses(text)):
            return UNREAD_GAP + text[:_SHOWN_CHARS]
    return None


def of_answers(control: str, question: Mapping[str, Any], answers: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The flaws besides the question that the limitations of these ``answers`` (by who gave them) report.

    ``lead`` marks those that become a finding of their own: of a kind that is worth it, and in the asked function.
    """
    name = str((question.get("subject") or {}).get("name") or "").rpartition(" in ")[2]
    found: dict[str, dict[str, Any]] = {}
    for who, answer in answers.items():
        blocked = any(str(item).startswith((GAP, UNREAD_GAP)) for item in answer.get("gaps") or ())
        for text in answer.get("limitations") or ():
            said = kinds(text)
            if text in found:
                found[text]["said_by"].append(who)
            elif said and (_BESIDES.search(text) or blocked):
                found[text] = {"text": text, "kinds": sorted(said), "said_by": [who],
                               "lead": bool(said & LEADS) and not _elsewhere(text, name)}
    return list(found.values())


def finding(answer: Mapping[str, Any]) -> dict[str, Any] | None:
    """The flaws besides the question of one answered obligation, as an unresolved answer of their own.

    It rests on what both answers cite in the asked function, and has no part of the answer to the question itself.
    """
    if not (texts := [item["text"] for item in answer.get(FIELD) or () if item.get("lead")]):
        return None
    question = answer["obligation"]
    place = (question.get("subject") or {}).get("locator") or {}
    cited = {digest(ref): ref for given in (answer, answer.get("independent_assessment") or {})
             for relation in ("supporting", "contradictory") for ref in given.get(relation) or ()
             if _inside(ref.get("locator") or {}, place)}
    return {"obligation": {**question, "obligation_id": digest({"besides": question["obligation_id"]})},
            "besides": question["obligation_id"], "outcome": "cannot_verify", "final_outcome": "cannot_verify",
            "disposition": "unresolved", "rationale": " ".join(texts), "supporting": [],
            "contradictory": list(cited.values()), "citation_checks": [], "hypotheses": [], "assumptions": [],
            "evidence_requests": [], "limitations": [], "gaps": []}


def _inside(cited: Mapping[str, Any], place: Mapping[str, Any]) -> bool:
    lines, whole = cited.get("lines"), place.get("lines")
    return bool(cited.get("path") and cited["path"] == place.get("path") and lines and whole
                and lines[0] <= whole[1] and whole[0] <= lines[1])
