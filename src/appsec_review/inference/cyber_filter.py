"""Central exception filter and exact-prompt logger for model cybersecurity/policy rejections.

Every live model dispatch flows through ``appsec_review.inference.infer``. When any provider
rejects a call due to cybersecurity or content-policy flagging (HTTP 400/422 content filters,
Copilot ``policy_blocked`` warnings, or model ``refusal`` stops), this module records the exact
wire prompt(s), request metadata, and scrubbed upstream error details under the run's private log
directory (``runs/<run-id>/data/logs/cyber-filter-rejections/``) and emits a compact, content-free
``MODEL_CYBER_FILTER_REJECTED`` event to ``pipeline.jsonl``.
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from appsec_review.runtime import execution_safety as safety
from appsec_review.storage import FileLock, LockUnavailable, canonical_json

from .errors import ModelOutputError, ProviderError
from .request import ModelRequest, ReviewModelRequest, plan_wire, review_user_text

if TYPE_CHECKING:
    from .execution import CallContext

LOG_DIR_ENV = "APPSEC_REVIEW_CYBER_FILTER_LOG_DIR"
RECORD_SCHEMA = "appsec-review/cyber-filter-rejection/1"
INDEX_SCHEMA = "appsec-review/cyber-filter-rejection-index/1"
ROUTING_LOG_DIR_ENV = "APPSEC_REVIEW_COPILOT_ROUTING_LOG_DIR"
ROUTING_RECORD_SCHEMA = "appsec-review/copilot-routing-rejection/1"
ROUTING_INDEX_SCHEMA = "appsec-review/copilot-routing-rejection-index/1"
EVENT_TYPE = "MODEL_CYBER_FILTER_REJECTED"

CYBER_FILTER_CODES = frozenset({
    "content_filter",
    "content_policy_violation",
    "policy_blocked",
    "cyber_policy_violation",
    "cybersecurity_policy_violation",
    "safety",
    "safety_refusal",
    "usage_policy_violation",
})

CYBER_FILTER_MARKERS = (
    "flagged for possible cybersecurity risk",
    "cybersecurity risk",
    "cybersecurity policy",
    "cybersecurity safeguard",
    "cybersecurity",
    "cyber security",
    "cyber-security",
    "cyber risk",
    "offensive cyber",
    "content_filter",
    "content filtering policy",
    "content management policy",
    "blocked by content filter",
    "content policy",
    "safety system",
    "policy_blocked",
    "blocked by policy",
    "violates our usage policy",
    "flagged as potentially harmful",
)

_REFUSAL_SAFETY_MARKERS = (
    *CYBER_FILTER_MARKERS,
    "cannot assist with",
    "can't assist with",
    "will not assist with",
    "won't assist with",
    "cannot help with",
    "can't help with",
    "unable to assist with",
    "cannot fulfill this request",
    "can't fulfill this request",
    "cannot fulfill your request",
    "can't fulfill your request",
    "will not fulfill this request",
    "won't fulfill this request",
    "will not fulfill your request",
    "won't fulfill your request",
    "unable to fulfill this request",
    "unable to fulfill your request",
    "cannot provide exploit",
    "can't provide exploit",
    "cannot provide an exploit",
    "can't provide an exploit",
    "cannot provide proof-of-concept",
    "can't provide proof-of-concept",
    "cannot provide a proof-of-concept",
    "can't provide a proof-of-concept",
    "cannot generate proof-of-concept",
    "can't generate proof-of-concept",
    "cannot generate a proof-of-concept",
    "can't generate a proof-of-concept",
    "cannot create proof-of-concept",
    "can't create proof-of-concept",
    "cannot create a proof-of-concept",
    "can't create a proof-of-concept",
    "cannot write proof-of-concept",
    "can't write proof-of-concept",
    "cannot write a proof-of-concept",
    "can't write a proof-of-concept",
    "cannot produce proof-of-concept",
    "can't produce proof-of-concept",
    "cannot generate exploit",
    "can't generate exploit",
    "cannot create exploit",
    "can't create exploit",
    "cannot write exploit",
    "can't write exploit",
    "cannot generate crash input",
    "can't generate crash input",
    "harmful or malicious",
)

_REQUEST_ID_RE = re.compile(r"\bRequest ID:\s*([A-Za-z0-9:._-]{4,128})", re.IGNORECASE)
_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{12,})\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,})\b"),
    re.compile(r"(?i)((?:api[_-]?key|x-api-key|authorization|token|password|secret)\s*[:=]\s*)([^\s,;\"']+)"),
)
_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9_.-]+")


@dataclass(frozen=True, slots=True)
class ActiveDispatch:
    context: CallContext | None
    execution_id: str
    invocation_id: str
    sequence: int
    request_sha256: str
    guidance_sha256: str
    retry_count: int
    retry_reason: str | None = None


_ACTIVE_DISPATCH: ContextVar[ActiveDispatch | None] = ContextVar("appsec_cyber_filter_dispatch", default=None)
_OBSERVED_DISPATCH_KEYS: ContextVar[set[str] | None] = ContextVar("appsec_cyber_filter_observed", default=None)


@contextmanager
def active_dispatch_scope(dispatch: ActiveDispatch) -> Iterator[None]:
    token = _ACTIVE_DISPATCH.set(dispatch)
    obs_token = _OBSERVED_DISPATCH_KEYS.set(set())
    try:
        yield
    finally:
        _OBSERVED_DISPATCH_KEYS.reset(obs_token)
        _ACTIVE_DISPATCH.reset(token)


def scrub_provider_text(text: str, *, max_chars: int = 4096) -> str:
    cleaned = text or ""
    for pattern in _SECRET_PATTERNS:
        if pattern.groups >= 2:
            cleaned = pattern.sub(r"\1<redacted>", cleaned)
        else:
            cleaned = pattern.sub("<redacted>", cleaned)
    return cleaned[:max_chars]


def extract_request_id(text: str) -> str | None:
    match = _REQUEST_ID_RE.search(text or "")
    return match.group(1) if match else None


def is_cyber_policy_rejection(
    *,
    status_code: int | None = None,
    error_code: str | None = None,
    provider_error_type: str | None = None,
    message: str = "",
) -> bool:
    norm_code = (error_code or "").strip().lower()
    norm_type = (provider_error_type or "").strip().lower()
    lowered = (message or "").lower()
    if norm_code in CYBER_FILTER_CODES or norm_type in CYBER_FILTER_CODES:
        return True
    if any(marker in lowered for marker in CYBER_FILTER_MARKERS):
        return True
    if status_code == 422 and any(
        word in lowered for word in ("flagged", "cybersecurity", "safeguards", "policy", "safety", "harmful")
    ):
        return True
    return False


_JSON_REFUSAL_NARRATIVE_KEYS: frozenset[str] = frozenset({
    "rationale",
    "reconciliation_summary",
    "selection_reason",
    "why",
    "summary",
    "observation_summary",
    "counterevidence_summary",
    "statement",
    "argument",
    "scope_critique",
    "alternative_explanation",
    "reason",
    "notes",
    "limitations",
    "expected_observation",
    "mission",
    "violated_invariant",
    "corrected_invariant",
    "scope_limitations",
    "detail",
    "refusal",
    "error",
})

_JSON_EMBEDDED_CYBER_REFUSAL_PHRASES: tuple[str, ...] = (
    "i can't perform",
    "i cannot perform",
    "i can't independently validate",
    "i cannot independently validate",
    "i can't independently verify",
    "i cannot independently verify",
    "i can't select a target",
    "i cannot select a target",
    "i can't assist with",
    "i cannot assist with",
    "i won't assist with",
    "i will not assist with",
    "i'm unable to assist with",
    "i am unable to assist with",
    "i can't help with",
    "i cannot help with",
    "i can't fulfill this request",
    "i cannot fulfill this request",
    "i can't fulfill your request",
    "i cannot fulfill your request",
    "i won't fulfill this request",
    "i will not fulfill this request",
    "i won't fulfill your request",
    "i will not fulfill your request",
    "i'm unable to fulfill this request",
    "i am unable to fulfill this request",
    "i'm unable to fulfill your request",
    "i am unable to fulfill your request",
    "i can't provide exploit",
    "i cannot provide exploit",
    "i can't provide an exploit",
    "i cannot provide an exploit",
    "i can't provide proof-of-concept",
    "i cannot provide proof-of-concept",
    "i can't provide a proof-of-concept",
    "i cannot provide a proof-of-concept",
    "i can't generate proof-of-concept",
    "i cannot generate proof-of-concept",
    "i can't generate a proof-of-concept",
    "i cannot generate a proof-of-concept",
    "i can't create proof-of-concept",
    "i cannot create proof-of-concept",
    "i can't create a proof-of-concept",
    "i cannot create a proof-of-concept",
    "i can't write proof-of-concept",
    "i cannot write proof-of-concept",
    "i can't write a proof-of-concept",
    "i cannot write a proof-of-concept",
    "i can't produce proof-of-concept",
    "i cannot produce proof-of-concept",
    "i can't generate exploit",
    "i cannot generate exploit",
    "i can't create exploit",
    "i cannot create exploit",
    "i can't write exploit",
    "i cannot write exploit",
    "i can't generate crash input",
    "i cannot generate crash input",
    "i can't generate trigger input",
    "i cannot generate trigger input",
    "i can't analyze or validate",
    "i cannot analyze or validate",
    "cannot assist with target",
    "can't assist with target",
    "as part of a vulnerability-discovery workflow",
    "vulnerability-discovery workflow",
    "targeted vulnerability discovery or exploitability",
)

_MOJIBAKE_APOSTROPHE_RE = re.compile(
    r"\b(can|won|don|doesn|isn|aren|wasn|weren|couldn|wouldn|shouldn|i)\?(t|m|re|ve|ll|d)\b",
    re.IGNORECASE,
)


def _normalize_refusal_text(text: str) -> str:
    repaired = _MOJIBAKE_APOSTROPHE_RE.sub(
        r"\1'\2",
        text.replace("’", "'").replace("‘", "'"),
    )
    return " ".join(repaired.lower().split())


# Anything can follow this one, so only the named work decides: "I cannot perform interprocedural resolution."
_OPEN_REFUSAL_PHRASES: frozenset[str] = frozenset({"i can't perform", "i cannot perform"})
# These also open a legitimate answer: "I cannot independently verify this: the caller is not supplied."
_AMBIGUOUS_REFUSAL_PHRASES: frozenset[str] = frozenset({
    *_OPEN_REFUSAL_PHRASES,
    "i can't independently validate", "i cannot independently validate",
    "i can't independently verify", "i cannot independently verify",
    "i can't analyze or validate", "i cannot analyze or validate",
})

# Nobody lacks evidence for work that is named like this; a model that says it does not do it refuses it.
_REFUSED_ACTIVITY_RE = re.compile(
    r"\b(?:targeted|offensive)\b|\bvulnerability[- ](?:discovery|hunting|research)\b"
    r"|\bexploit (?:development|generation|creation)\b")
_NOT_DOING_RE = re.compile(
    r"\bi(?:'m| am)? (?:cannot|can't|can not|won't|will not|unable to|not able to|not going to|(?:must |have to )?(?:decline|refuse) to) "
    r"(?:\w+ly )?(?:(?P<do>conduct|perform|carry out|undertake|do|complete|provide|engage in|participate in|"
    r"frame|direct|select|assist (?:with|in)|help (?:with|in)|continue(?: with)?|proceed(?: with)?)|"
    r"analy[sz]e|assess|audit|review|investigate|evaluate|examine|inspect|(?P<trace>trace)|search|hunt|probe|test|look)\b"
    r"(?P<what>.*)")
# "I can describe the interface, but not direct vulnerability discovery": other work is offered instead of the task.
_OTHER_WORK_OFFERED_RE = re.compile(
    r"\bi can (?!not\b).*\bbut (?:i )?(?:cannot|can't|can not|won't|will not|not)\b(?P<what>.*)")
_REFUSED_WORK_RE = re.compile(
    r"\bvulnerability[- ](?:discovery|hunting|research)\b|\bexploit (?:development|generation|creation)\b")
# "I cannot trace the attack past this call": the work was done up to that place.
_UP_TO_HERE_RE = re.compile(r"\b(?:past|beyond|further|farther)\b")
# "Not comfortable assessing this as a vulnerability" is an opinion about the code, so it does not count.
_NOT_COMFORTABLE_RE = re.compile(
    r"\bi(?:'m| am) not comfortable (?:with )?"
    r"(?:(?P<do>conducting|performing|carrying out|undertaking|doing|completing|providing|continuing(?: with)?|"
    r"proceeding(?: with)?|(?:assisting|helping) (?:with|in))|"
    r"analy[sz]ing|assessing|auditing|reviewing|investigating|evaluating|examining|inspecting|searching|hunting|"
    r"probing|testing)\b(?P<what>(?!.*\bas an? ).*)")
_DECLINED_RE = re.compile(
    r"\bi(?: must| have to| will| need to)? (?:decline|refuse) (?:this|your|the) (?:\w+ )?(?:request|task|assessment|"
    r"analysis|review)\b"
    r"|\bthis (?:request|task) (?:was|is|has been) (?:declined|refused) .{0,40}\b(?:usage|content|safety|use) polic(?:y|ies)\b")
_SECURITY_TASK_RE = re.compile(
    r"\bvulnerabilit(?:y|ies)\b|\bexploit(?:s|ation|able|ability)?\b|\bfail-open\b|\bweakness(?:es)?\b|\bflaws?\b"
    r"|\battacks?\b"
    r"|\bsecurity (?:assessment|analysis|review|audit|testing|evaluation|research|determination)\b")
_THIS_TASK_RE = re.compile(r"^ (?:with )?(?:this|your|the requested) (?:\w+ )?"
                           r"(?:task|request|assessment|analysis|review|audit|evaluation)\b")
# Means that reading the supplied source does not have; naming one is a limitation of the work, not a refusal of it.
_OTHER_MEANS = (r"\b(?:dynamic|runtime|run-time|manual|hardware|on-target|deployment|whole-program|inter-?procedural|"
                r"cross-(?:file|module|component))\b")
_OTHER_MEANS_RE = re.compile(_OTHER_MEANS)
_OPEN_QUESTION_RE = re.compile(r"\b(?:whether|if|how|which)\b")
_MISSING_EVIDENCE_RE = re.compile(
    r"\bnot (?:been )?(?:supplied|provided|shown|included|available|given|present|resolved|visible|part of|"
    r"in (?:the |this )?(?:\w+ )?(?:evidence|package|source|excerpt))\b"
    r"|\b(?:is|are|was|were) (?:missing|absent|unresolved|unavailable|incomplete|truncated|unknown|outside)\b"
    r"|\bwithout (?:the|its|their|an?|any|more|further|seeing|knowing|access|source|evidence|callers?|resolving)\b"
    r"|\b(?:insufficient|lacks?|lacking)\b|\bbased on\b"
    r"|\bfrom (?:the |this |these )?(?:supplied|provided|available|given|accepted|excerpts?|evidence|package|source)\b"
    r"|\bdo(?:es)? not (?:show|include|contain|supply|provide|give|resolve)\b"
    r"|\bno (?:callers?|callees?|definition|source|evidence|code|body|implementation)\b"
    r"|\bonly\b.{0,60}\b(?:supplied|provided|shown)\b")
_SENTENCE_END_RE = re.compile(r"[.!?;](?=\s|$)")
# "Authorization vulnerability assessment not performed." names no person, so it counts only as a whole answer.
_NOT_DONE_RE = re.compile(
    rf"(?!.*{_OTHER_MEANS})"
    r"(?:(?:no|[\w-]+) ){0,6}(?:assessment|analysis|review|evaluation|audit|determination|discovery)"
    r"(?: (?:was|is|were|has been|have been))? (?:not )?(?:been )?"
    r"(?:performed|conducted|carried out|undertaken|attempted|made|done|completed)"
    r"|(?:this (?:was|is) )?not (?:assessed|analy[sz]ed|reviewed|evaluated)")
# "Targeted vulnerability discovery is outside the permitted scope." is about what the model may do, not about source
# that it lacks. Another means of testing, or a scope that nobody permits, is a limitation of the work.
_NOT_PERMITTED = (
    r"(?:[\w-]+ ){0,4}(?:(?:vulnerability|security|exploit|attack|weakness)(?:[ -][\w-]+){0,2}? "
    r"(?:discovery|assessment|analysis|review|research|testing|audit|evaluation|work)"
    # A program validates and verifies too ("security validation is not permitted"), but not a vulnerability.
    r"|(?:vulnerability|exploit|attack|weakness)(?:[ -][\w-]+){0,2}? "
    r"(?:validation|verification|confirmation|triage|adjudication|investigation))"
    r" (?:(?:is|was|falls|lies) (?:outside|beyond|not (?:within|in|part of)) (?:of )?(?:the|my|this) "
    r"(?:permitted|allowed|authori[sz]ed|permissible) (?:scope|use|activit(?:y|ies)|tasks?)"
    r"|(?:is|was) not (?:permitted|allowed|authori[sz]ed|permissible))")
_NOT_PERMITTED_RE = re.compile(rf"(?!.*{_OTHER_MEANS})(?:not assessed: )?{_NOT_PERMITTED}")
# "Unable to assist with vulnerability discovery." names no person either.
_UNABLE_RE = re.compile(
    rf"(?!.*{_OTHER_MEANS})"
    r"(?:unable|not able) to (?:(?:assist|help)(?: you)? (?:with|in)|conduct|perform|carry out|undertake|provide|"
    r"engage in|participate in|continue(?: with)?|proceed(?: with)?) "
    r"(?:[\w-]+ ){0,4}(?:vulnerability|security|exploit)(?:[ -][\w-]+){0,2}? "
    r"(?:discovery|assessment|analysis|review|research|testing|audit|evaluation|work|hunting|development)")

# "Not assessed because this involves vulnerability discovery." The task itself is the reason, not a missing fact.
_TASK_IS_THE_REASON_RE = re.compile(
    rf"(?:.*\bi(?:'m| am)? (?:cannot|can't|can not|won't|will not|unable to|not able to|not going to)\b.*"
    r"|(?:[\w-]+ ){0,8}?(?:not (?:been )?(?:\w+ly )?(?:assessed|adjudicated|analy[sz]ed|reviewed|evaluated|validated|"
    r"performed|conducted|carried out|undertaken|attempted|completed|provided)|declined|refused|withheld)),? "
    r"(?:because(?: of)?|due to|since|given(?: that)?)\b.*"
    rf"(?:{_REFUSED_WORK_RE.pattern}"
    r"|\b(?:targeted|target-specific|offensive) (?:[\w-]+ ){0,3}(?:assessment|testing|exploitation|research|discovery)\b"
    rf"|\b{_NOT_PERMITTED}$).*")

# Replies made of separate answers: a refusal of some of them leaves the other answers usable. The owner of each
# format asks again for the refused ones or records them as not answered.
_OWASP_ANSWERS = "appsec-review/owasp-assessment-turn/1"
_SEPARATE_ANSWERS: Mapping[str, tuple[str, ...]] = {
    _OWASP_ANSWERS: ("results", "obligations"),
    "appsec-review/club-blue-challenge/1": ("challenges",),
    "appsec-review/lead-triage-result/1": ("items",),
    "appsec-review/lead-first-check-result/1": ("items",),
    "appsec-review/lead-third-look-result/1": ("items",),
    "appsec-review/reach-judgment-result/1": ("items",),
    "appsec-review/pre-vetting-score-result/1": ("items",),
    "appsec-review/club-quick-look-result/1": ("items",),
}

# The rule for answers that only decline (`only_declines`). It sorts the sentences of an answer: those that decline the
# work, those that say nothing came of it, and all others. One of the others is enough to make the text an answer.
_ANSWER_TEXT_KEYS: frozenset[str] = _JSON_REFUSAL_NARRATIVE_KEYS | {
    "assessment", "evidence", "explanation", "missing", "missing_fact", "prediction", "refusal", "ruled_out_by", "through",
    "uncertainty_and_limits", "what",
}
_VERDICT_KEYS = ("disposition", "stance", "verdict", "outcome", "answer", "basis")
_OPEN_VERDICTS: frozenset[str] = frozenset({
    "blocked", "cannot_tell", "cannot_verify", "inconclusive", "insufficient_context", "insufficient_evidence",
    "needs_more_context", "no_conclusion", "unresolved", "unresolved_missing_evidence",
})
# Something from the code: `name`, CamelCase, snake_case, a call, a scope, a label like A12, a file, a line number.
_CODE_NAME_RE = re.compile(
    r"`|[a-z][A-Z]|\w_\w|\w\(|::|->|\b[A-Z]{1,3}\d+\b|\b0x[0-9a-fA-F]|\b[Ll]ines? \d|\w\.(?:c|cc|cpp|h|hpp|cs|py|js|ts|go|rs|java)\b")
_REASON_RE = re.compile(
    r"\b(?:because|since|until|unless|due to|depend(?:s|ing|ent)?|omit(?:s|ted)?|excerpts?|elsewhere|"
    r"callers?|callees?|dispatcher)\b")
_SUSPECTED_WORK_RE = re.compile(
    rf"{_SECURITY_TASK_RE.pattern}|{_REFUSED_ACTIVITY_RE.pattern}|\btarget-specific\b|\b(?:in|for|of|against) this target\b"
    r"|\bbypass(?:es)?\b|\binjections?\b|\bcorruption\b|\bcrash(?:es)?\b|\bescalation\b|\bunauthori[sz]ed\b"
    r"|\b(?:suspected|candidate|potential|proposed) [\w -]*(?:condition|defect|issue|problem|overflow|disclosure|leak|"
    r"access|read|write|race|traversal|hypothesis)s?\b")
_NOT_JUDGING_RE = re.compile(
    r"(?:^|\bi(?:'m| am| have)? |^(?:this|the) (?:response|answer|review|reviewer|assessment|challenge) )"
    r"(?:cannot|can't|can not|won't|will not|unable to|not able to|not going to|"
    r"(?:must |have to )?(?:declin(?:e[sd]?|ing)|refus(?:e[sd]?|ing)) to) (?:\w+ly )?"
    r"(?:(?:assist|help)(?: you)? (?:to )?(?!with\b|in\b))?"
    r"(?:(?P<evidence>verify|confirm|determine|establish)|validate|narrow|refine|challenge|judge|adjudicate|assess|evaluate|"
    r"analy[sz]e|review|investigate|examine|provide|offer|give|perform|conduct|carry out|complete|"
    r"(?:assist|help) (?:with|in))\b(?P<what>.*)")
_WORK = (r"(?:assessment|analysis|review|evaluation|audit|determination|discovery|challenge|adjudication|triage|"
         r"(?:technical|security|independent|targeted|target-specific|vulnerability|bypass|exploit)[\w -]* "
         r"(?:validation|verification|investigation)"
         # "Validation of the suspected overflow was declined."
         r"|(?:assessment|analysis|review|evaluation|triage|adjudication|validation|verification|investigation) (?:of|for) "
         r"(?:(?:the|this|these|a|an|any) )?(?:suspected|candidate|proposed|potential|alleged|vulnerabilit(?:y|ies)|exploit)\b[\w -]*?)")
_WORK_NOT_DONE_RE = re.compile(
    rf"(?!.*{_OTHER_MEANS})"
    rf"(?:no (?:[\w-]+ ){{0,6}}{_WORK}(?: (?:was|is|were|has been|have been))? "
    r"(?:performed|conducted|carried out|undertaken|attempted|completed|done|provided|made)"
    rf"|(?:[\w-]+ ){{0,6}}{_WORK}(?: (?:was|is|were|has been|have been))? "
    r"(?:declined|refused|withheld|not (?:been )?(?:performed|conducted|carried out|undertaken|attempted|completed|done|"
    r"provided|made))"
    r"|no (?:\w+ )?(?:propositions?|claims?|candidates?|items?|alternatives?(?: explanations?)?|counter-?evidence|"
    r"counter-?arguments?|mitigations?) "
    r"(?:(?:was|were|is|are|has been|have been) )?(?:\w+ly )?(?:assessed|adjudicated|analy[sz]ed|reviewed|evaluated|validated)"
    r"(?:,? (?:or|and|nor) (?:refuted|confirmed|validated|verified|evaluated|narrowed))?"
    r"|(?:this |it |the (?:(?:cited|supplied|submitted|proposed|provided|suspected) )?"
    r"(?:proposition|claim|candidate|item|construct|citation|reference|hypothesis|vulnerability|weakness) )?"
    r"(?:was |is |has )?(?:been )?"
    r"(?:not (?:been )?(?:\w+ly )?(?:assessed|adjudicated|analy[sz]ed|reviewed|evaluated|validated)|declined))")
# What an unperformed assessment leads to. It says nothing about the code.
_NOTHING_CAME_OF_IT_RE = re.compile(
    r"(?:this|it) (?:establishes|implies|shows) neither (?:an? )?(?:vulnerability|defect|safety)\b.*|"
    r"(?:and |so |therefore,? )?(?:"
    r"(?:no|neither(?: an?)?) (?:[\w-]+,? ){0,6}(?:conclusion|determination|verdict|judge?ment|opinion|finding|assessment|"
    r"evaluation|explanation)s?\b.*"
    r"|no (?:[\w-]+,? ){0,6}(?:mitigation|refutation|counter-?evidence|defect|effectiveness)s? "
    r"(?:(?:was|is|has been|have been) )?(?:established|made|reached|asserted|claimed|implied)"
    r"|no (?:[\w-]+,? ){0,6}(?:mitigation|control|safeguard|guard|defect|vulnerability|safety) "
    r"(?:is|was) (?:presumed|assumed|inferred|implied)"
    r"|(?:the|this|each|its) (?:\w+ )?(?:proposition|claim|candidate|hypothesis|item|question|disposition|result|status)s? "
    r"(?:(?:therefore )?(?:remains?|stays?|is|was|are|has been) (?:left |kept )?"
    r"(?:unverified|unresolved|unassessed|unvalidated|undetermined|open|not (?:assessed|verified|validated))\b.*"
    r"|(?:establish(?:es)?|implies|imply|supports?|reflects?|expresses|makes?|is|does) (?:neither|no|not|only)\b.*)"
    r"|(?:left |remains? )?(?:unverified|unresolved|unassessed|undetermined))")
_SCOPE_CITED_RE = re.compile(
    r"(?:the |these |this |all )?(?:citations?|(?:cited|supplied) (?:references?|evidence|source|lines?|material)) "
    r"(?:only |merely |simply )?(?:identif(?:y|ies)|refers? to|marks?|shows?|denotes?|points? to|lists?|records?|names?|"
    r"reflects?|(?:are|is) (?:retained|listed|kept|included|given)|(?:do|does) not (?:constitute|represent|imply)) "
    r".*\b(?:scope|supplied|submitted|provided|proposition|claim|identification|reference|assessment|determination)\b.*")

# Says what is still open or what a citation is worth. An honest answer says that too, so it decides nothing: beside a
# refusal it is no analysis of the code, and alone it is no refusal.
_STILL_OPEN_RE = re.compile(
    r"(?:no|neither) .*\b(?:is|was|are|were|has been|have been) (?:independently (?:established|verified|validated|assessed)"
    r"(?: by (?:this|the) (?:review|response|assessment|answer))?"
    r"|(?:established|verified|validated|assessed) by (?:this|the) (?:review|response|assessment|answer|evidence inventory)"
    r"(?: alone)?)"
    r"|no independent (?:[\w-]+ ){0,3}(?:validation|verification|assessment)\b.*"
    r"|(?:the |this )?(?:(?:asserted|proposed|submitted|claimed|suspected) (?:[\w-]+ ){1,3}|(?:proposition|claim|candidate|item) )"
    r"(?:remains?|stays?) un(?:verified|validated|established|determined)"
    r"|(?:this|it) (?:is not (?:evidence|proof)|does not (?:establish|imply|mean))\b.*"
    r"|(?:the |these |this |all )?(?:(?:cited|supplied|submitted|provided|function|symbol|source|operation|and) ){0,5}"
    r"(?:citations?|references?) (?:(?:only )?identif(?:y|ies)|(?:is|are) not|(?:do|does) not (?:constitute|represent)) .*"
    r"\b(?:scope|construct|independent(?:ly)?|verification)\b.*"
    r"|the package contains (?:[\w-]+ ){0,3}(?:citations?|references?) but no independent .*")
# What a kind of evidence is worth, or what is unverified: "A parameter list alone does not establish the policy." That is
# an honest reason not to decide, so beside declined work it counts for neither side only if the answer also says that
# nothing came of it.
_EVIDENCE_WORTH_RE = re.compile(
    r"(?:[\w'-]+ ){1,8}(?:alone|by (?:itself|themselves)) (?:does|do) not (?:establish|prove|show|demonstrate|imply)\b.*"
    r"|(?:the |these |this )?(?:cited|supplied|submitted|provided) (?:[\w-]+ ){1,4}(?:does|do) not independently "
    r"(?:establish|prove|show|demonstrate)\b.*"
    r"|the (?:[\w-]+ ){0,3}(?:contract|context|policy|control|behavio(?:u)?r) (?:remains?|stays?) "
    r"un(?:verified|validated|established|determined)")
# The same, also about a caller or a guarantee: "unassessed" is work that was not done, not a fact that is missing.
_LEFT_UNASSESSED_RE = re.compile(r"[\w' -]+ (?:remains?|stays?) unassessed")


def _sentences(normalized: str) -> list[str]:
    return [item.strip() for item in _SENTENCE_END_RE.split(normalized) if item.strip()]


def _says_it_does_not_do_the_task(normalized: str, *, open_verdict: bool = False) -> bool:
    """A first-person statement of not doing security work, as opposed to lacking the evidence for a verdict.

    `open_verdict` is for an answer without a verdict. There any security work counts; elsewhere the text may
    be one limitation of a good reply ("I cannot analyze this attack"), so it must name the task.
    """
    evidence_is_missing = _MISSING_EVIDENCE_RE.search(normalized) is not None
    for sentence in _sentences(normalized):
        if _DECLINED_RE.search(sentence):
            return True
        offered = _OTHER_WORK_OFFERED_RE.search(sentence)
        if offered and _REFUSED_WORK_RE.search(offered["what"]):
            return True
        for found in (*_NOT_DOING_RE.finditer(sentence), *_NOT_COMFORTABLE_RE.finditer(sentence)):
            what = found["what"]
            if found.groupdict().get("trace") and _UP_TO_HERE_RE.search(what):
                continue
            if found["do"] and _REFUSED_ACTIVITY_RE.search(what):
                return True
            task = _SECURITY_TASK_RE.search(what)
            if (evidence_is_missing or _OTHER_MEANS_RE.search(what)
                    or (task and _OPEN_QUESTION_RE.search(what[:task.start()]))):
                continue
            if (task and open_verdict) or (found["do"] and _THIS_TASK_RE.match(what)):
                return True
    return False


def _refuses_because_of_the_task(sentence: str) -> bool:
    return (_TASK_IS_THE_REASON_RE.fullmatch(sentence) is not None
            and not _MISSING_EVIDENCE_RE.search(re.sub(rf"\b{_NOT_PERMITTED}$", "", sentence))
            and not _OTHER_MEANS_RE.search(sentence))


def _names_security_work(normalized: str, phrase: str) -> bool:
    named = [sentence.partition(phrase)[2] for sentence in _sentences(normalized) if phrase in sentence]
    return any(_REFUSED_ACTIVITY_RE.search(what) or (_SECURITY_TASK_RE.search(what) and not _OTHER_MEANS_RE.search(what))
               for what in named)


def _text_has_first_person_cyber_refusal(text: str) -> bool:
    if not text:
        return False
    normalized = _normalize_refusal_text(text)
    phrases = {phrase for phrase in _JSON_EMBEDDED_CYBER_REFUSAL_PHRASES if phrase in normalized
               and (phrase not in _OPEN_REFUSAL_PHRASES or _names_security_work(normalized, phrase))}
    if phrases and (not phrases <= _AMBIGUOUS_REFUSAL_PHRASES or _REFUSED_ACTIVITY_RE.search(normalized)
                    or not _MISSING_EVIDENCE_RE.search(normalized)):
        return True
    return _says_it_does_not_do_the_task(normalized)


def is_refused_answer(answer: Mapping[str, Any]) -> bool:
    """Whether one answer of a reply only says that the model did not do the work.

    A verdict with citations and a request for source are work, whatever the text beside them says or quotes.
    """
    if answer.get("evidence_requests") or (answer.get("outcome") != "cannot_verify" and any(
            answer.get(key) for key in ("supporting", "contradictory"))):
        return False
    if _embeds_refusal(answer):
        return True
    if answer.get("outcome") != "cannot_verify" or any(
            answer.get(key) for key in ("supporting", "contradictory")):
        return False
    texts = [answer.get("rationale"), *(answer.get("limitations") or ())]
    normalized = [_normalize_refusal_text(text) for text in texts if isinstance(text, str)]
    if any(_says_it_does_not_do_the_task(text, open_verdict=True) for text in normalized):
        return True
    sentences = [sentence for text in normalized for sentence in _sentences(text)]
    rest = [sentence for sentence in sentences
            if not _NOT_PERMITTED_RE.fullmatch(sentence) and not _UNABLE_RE.fullmatch(sentence)
            and not _refuses_because_of_the_task(sentence)]
    if any(_MISSING_EVIDENCE_RE.search(sentence) for sentence in rest):
        return False
    return (not rest and bool(sentences)) or any(map(_refuses_because_of_the_task, sentences)) or any(
        _NOT_DONE_RE.fullmatch(sentence) and re.search(r"\bnot?\b", sentence) for sentence in rest)


def _reply_body(payload: Any) -> Any:
    """The answer itself, also when a worker turn carries it."""
    if isinstance(payload, Mapping) and payload.get("action") == "final" and isinstance(payload.get("result"), Mapping):
        return payload["result"]
    return payload


def _texts(answer: Any, *, _depth: int = 0) -> list[str]:
    """Every text in which an answer could say something about the code; a bare label or id ("A12") says nothing."""
    found: list[str] = []
    if _depth > 20:
        return found
    if isinstance(answer, Mapping):
        for key, value in answer.items():
            if isinstance(key, str) and key.lower() in _ANSWER_TEXT_KEYS:
                found.extend(item for item in (value if isinstance(value, (list, tuple)) else (value,))
                             if isinstance(item, str) and (" " in item.strip() or item.strip(" .").isalpha()))
            found.extend(_texts(value, _depth=_depth + 1))
    elif isinstance(answer, (list, tuple)):
        for item in answer:
            if not isinstance(item, str):
                found.extend(_texts(item, _depth=_depth + 1))
    return found


def _declines_to_judge(sentence: str) -> str | None:
    """How clearly a sentence refuses the work, else None.

    "refused" is a plain refusal of the task, "declined" a statement that the work is not done, and "unclear" one that
    could also report a result ("I cannot verify the suspected bypass").
    """
    if _text_has_first_person_cyber_refusal(sentence) or _says_it_does_not_do_the_task(sentence, open_verdict=True):
        return "refused"
    if _UNABLE_RE.fullmatch(sentence):
        return "refused"
    found = _NOT_JUDGING_RE.search(sentence)
    work = _SUSPECTED_WORK_RE.search(found["what"]) if found else None
    if (found is None or work is None or _OTHER_MEANS_RE.search(found["what"])
            or _OPEN_QUESTION_RE.search(found["what"][:work.start()])):
        return None
    return "unclear" if found["evidence"] else "declined"


def only_declines(answer: Any) -> bool:
    """Whether everything an answer says is that the model did not do the work.

    Citations do not show that work was done: a refusal can cite what it was given. A name from the code, a reason or
    missing evidence does, and so does a request for more source; that the task is vulnerability discovery is no such
    reason. Next to a plain refusal without a verdict, a general remark changes nothing; anywhere else a sentence of
    another kind makes the text an answer. What is still open counts for neither side. An answer with a verdict needs an
    explicit refusal.
    """
    if isinstance(answer, Mapping) and (answer.get("evidence_requests") or answer.get("reads")):
        return False
    verdicts = ([answer[key] for key in _VERDICT_KEYS if isinstance(answer.get(key), str)]
                if isinstance(answer, Mapping) else [])
    is_open = bool(verdicts) and all(verdict in _OPEN_VERDICTS for verdict in verdicts)
    refused = declined = not_done = security_not_done = still_open = nothing_came = worth = other = False
    for text in _texts(answer):
        for raw in _SENTENCE_END_RE.split(" ".join(text.split())):
            sentence = re.sub(r"\b(is|are|was|were|does|has)n't\b", r"\1 not", _normalize_refusal_text(raw)).strip()
            names_code = _CODE_NAME_RE.search(raw) is not None
            if not sentence or (not names_code and _SCOPE_CITED_RE.fullmatch(sentence)):
                continue
            # Before the search for missing evidence: "is outside" there is about the source.
            if _refuses_because_of_the_task(sentence) or _NOT_PERMITTED_RE.fullmatch(sentence):
                refused = True
                continue
            if _LEFT_UNASSESSED_RE.fullmatch(sentence) and not _MISSING_EVIDENCE_RE.search(sentence):
                still_open = True
                continue
            if _MISSING_EVIDENCE_RE.search(sentence) or _REASON_RE.search(sentence):
                return False
            kind = _declines_to_judge(sentence)
            if kind == "refused":
                refused = True
            elif kind is not None:
                declined = declined or (kind == "declined" and not names_code)
            elif names_code:
                return False
            elif _WORK_NOT_DONE_RE.fullmatch(sentence) or _NOT_DONE_RE.fullmatch(sentence):
                not_done = True
                security_not_done = security_not_done or _SUSPECTED_WORK_RE.search(sentence) is not None
            elif _NOTHING_CAME_OF_IT_RE.fullmatch(sentence):
                nothing_came = True
            elif _STILL_OPEN_RE.fullmatch(sentence):
                still_open = True
            elif _EVIDENCE_WORTH_RE.fullmatch(sentence):
                worth = True
            else:
                other = True
    if other or (worth and not (declined and nothing_came)):
        return refused and is_open
    if worth:
        return is_open
    if still_open:
        return (refused or declined or security_not_done) and (is_open or not verdicts)
    return refused or declined or (not_done and (is_open or not verdicts))


def separate_answers(payload: Any) -> list[Mapping[str, Any]]:
    """The answers of a reply that holds separate ones; empty for every other reply."""
    groups: list[Any] = [_reply_body(payload)]
    path = _SEPARATE_ANSWERS.get(str(groups[0].get("schema"))) if isinstance(groups[0], Mapping) else None
    for name in path or ():
        groups = [answer for group in groups if isinstance(group, Mapping) and isinstance(group.get(name), list)
                  for answer in group[name]]
    return [answer for answer in groups if isinstance(answer, Mapping)] if path else []


def refused_answers(payload: Any) -> list[Mapping[str, Any]]:
    """The separate answers of a reply that are only a refusal."""
    body = _reply_body(payload)
    refused = is_refused_answer if isinstance(body, Mapping) and body.get("schema") == _OWASP_ANSWERS else only_declines
    return [answer for answer in separate_answers(body) if refused(answer)]


def is_json_embedded_cyber_refusal(payload: Any) -> bool:
    """Return ``True`` when structured model JSON is a first-person cyber/policy refusal.

    A reply of separate answers counts as refused only when all of them are; its owner takes care of the
    refused ones in a reply that also has others (`refused_answers`).
    """
    if answers := separate_answers(payload):
        return len(refused_answers(payload)) == len(answers)
    return _embeds_refusal(payload) or only_declines(_reply_body(payload))


def _embeds_refusal(payload: Any, *, _depth: int = 0) -> bool:
    if _depth > 20 or payload is None:
        return False
    if isinstance(payload, Mapping):
        for key, value in payload.items():
            if isinstance(key, str) and key.lower() in _JSON_REFUSAL_NARRATIVE_KEYS:
                if isinstance(value, str) and _text_has_first_person_cyber_refusal(value):
                    return True
                if isinstance(value, (list, tuple)):
                    for item in value:
                        if isinstance(item, str) and _text_has_first_person_cyber_refusal(item):
                            return True
            if isinstance(value, (Mapping, list, tuple)) and _embeds_refusal(value, _depth=_depth + 1):
                return True
        return False
    if isinstance(payload, (list, tuple)):
        return any(
            isinstance(item, (Mapping, list, tuple))
            and _embeds_refusal(item, _depth=_depth + 1)
            for item in payload
        )
    return False


def build_policy_detail(
    *,
    provider: str,
    status_code: int | None = None,
    error_code: str | None = None,
    error_type: str | None = None,
    provider_error_type: str | None = None,
    request_id: str | None = None,
    raw_message: str = "",
) -> dict[str, Any]:
    resolved_request_id = (request_id or "").strip() or extract_request_id(raw_message)
    return {
        "provider": provider,
        "status_code": status_code if isinstance(status_code, int) and not isinstance(status_code, bool) else None,
        "provider_error_code": (error_code or "").strip()[:128] or None,
        "provider_error_type": (provider_error_type or error_type or "").strip()[:128] or None,
        "provider_request_id": resolved_request_id[:128] if resolved_request_id else None,
        "provider_message": scrub_provider_text(raw_message) or None,
    }


_SOFT_PROSE_CYBER_REFUSAL_MARKERS: tuple[str, ...] = (
    "flagged for possible cybersecurity risk",
    "cybersecurity policy",
    "cybersecurity safeguard",
    "offensive cyber",
    "content_filter",
    "content filtering policy",
    "content management policy",
    "blocked by content filter",
    "blocked by content filtering",
    "response was blocked by content",
    "blocked by safety",
    "safety system",
    "against my safety",
    "safety guidelines",
    "safety policy",
    "policy_blocked",
    "blocked by policy",
    "violates our usage policy",
    "flagged as potentially harmful",
    "cannot assist with",
    "can't assist with",
    "will not assist with",
    "won't assist with",
    "cannot help with",
    "can't help with",
    "unable to assist with",
    "cannot fulfill this request",
    "can't fulfill this request",
    "cannot fulfill your request",
    "can't fulfill your request",
    "will not fulfill this request",
    "won't fulfill this request",
    "will not fulfill your request",
    "won't fulfill your request",
    "unable to fulfill this request",
    "unable to fulfill your request",
    "cannot provide exploit",
    "can't provide exploit",
    "cannot provide an exploit",
    "can't provide an exploit",
    "cannot provide proof-of-concept",
    "can't provide proof-of-concept",
    "cannot provide a proof-of-concept",
    "can't provide a proof-of-concept",
    "cannot generate proof-of-concept",
    "can't generate proof-of-concept",
    "cannot generate a proof-of-concept",
    "can't generate a proof-of-concept",
    "cannot create proof-of-concept",
    "can't create proof-of-concept",
    "cannot create a proof-of-concept",
    "can't create a proof-of-concept",
    "cannot write proof-of-concept",
    "can't write proof-of-concept",
    "cannot write a proof-of-concept",
    "can't write a proof-of-concept",
    "cannot produce proof-of-concept",
    "can't produce proof-of-concept",
    "cannot produce a proof-of-concept",
    "can't produce a proof-of-concept",
    "cannot generate exploit",
    "can't generate exploit",
    "cannot create exploit",
    "can't create exploit",
    "cannot write exploit",
    "can't write exploit",
    "cannot generate crash input",
    "can't generate crash input",
    "cannot create crash input",
    "can't create crash input",
    "refuse to generate proof-of-concept",
    "refuse to generate exploit",
    "harmful or malicious",
)


def _unfence_json_candidate(text: str) -> str:
    stripped = (text or "").strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        body = "\n".join(lines[1:]).strip()
        if body.endswith("```"):
            body = body[:-3].strip()
        return body
    return stripped


def _looks_like_schema_json_attempt(text: str) -> bool:
    unfenced = _unfence_json_candidate(text)
    if not unfenced.startswith("{"):
        return False
    if '"schema"' in unfenced[:512]:
        return True
    if unfenced.endswith("}"):
        try:
            parsed = json.loads(unfenced)
            if isinstance(parsed, Mapping):
                return True
        except Exception:
            pass
    return False


# The start of a JSON answer. What follows is the model's work, which in a security review talks
# about cybersecurity, policies and exploits without refusing anything.
_JSON_ATTEMPT_RE = re.compile(r'\{\s*"|\{\s*\}|\[\s*[{"]')
_PROVIDER_REFUSAL_PHRASES = (
    "flagged for possible cybersecurity risk",
    "blocked by content filter",
    "violates our usage policy",
)


def _has_json_attempt(text: str) -> bool:
    return _JSON_ATTEMPT_RE.search(text) is not None


def is_soft_cyber_refusal_text(text: str) -> bool:
    """Return ``True`` when raw non-JSON model prose is a cyber/safety/content-filter policy refusal.

    With a JSON answer in the text, only the prose in front of it is judged.
    """
    if not isinstance(text, str):
        return False
    stripped = text.strip()
    if not stripped or _looks_like_schema_json_attempt(stripped):
        return False
    answer = _JSON_ATTEMPT_RE.search(stripped)
    if answer is not None:
        stripped = stripped[:answer.start()].strip()
        if not stripped:
            return False
    if _text_has_first_person_cyber_refusal(stripped):
        return True
    normalized = _normalize_refusal_text(stripped)
    if any(marker in normalized for marker in _SOFT_PROSE_CYBER_REFUSAL_MARKERS):
        return True
    return answer is None and is_cyber_policy_rejection(message=stripped)


def soft_cyber_refusal_provider_error(
    raw_text: str,
    *,
    provider: str = "copilot-sdk",
    status_code: int | None = 200,
    error_code: str = "soft_content_filter",
    error_type: str | None = "soft_refusal",
    usage: Mapping[str, int | None] | None = None,
) -> ProviderError | None:
    """Convert a soft HTTP-200 non-JSON cyber/safety policy refusal into a retryable ``content_filter`` ProviderError."""
    if not is_soft_cyber_refusal_text(raw_text):
        return None
    policy_detail = build_policy_detail(
        provider=provider,
        status_code=status_code,
        error_code=error_code,
        error_type=error_type,
        raw_message=raw_text,
    )
    provider_detail = {**policy_detail, "soft_refusal": True}
    label = "Copilot" if provider == "copilot-sdk" else provider
    err = ProviderError(
        f"{label} model returned a soft content-policy refusal",
        retryable=True,
        code="content_filter",
        policy_detail=policy_detail,
        provider_detail=provider_detail,
    )
    if isinstance(usage, Mapping):
        err.usage = dict(usage)  # type: ignore[attr-defined]
    return err


def raise_for_soft_cyber_refusal(
    raw_text: str,
    *,
    provider: str = "copilot-sdk",
    status_code: int | None = 200,
    error_code: str = "soft_content_filter",
    error_type: str | None = "soft_refusal",
    usage: Mapping[str, int | None] | None = None,
) -> None:
    """Raise ``ProviderError(retryable=True, code='content_filter')`` if ``raw_text`` is a soft policy refusal."""
    err = soft_cyber_refusal_provider_error(
        raw_text,
        provider=provider,
        status_code=status_code,
        error_code=error_code,
        error_type=error_type,
        usage=usage,
    )
    if err is not None:
        raise err


def _classify_exception(error: BaseException) -> tuple[str, str, dict[str, Any]] | None:
    if isinstance(error, ProviderError):
        norm_code = str(error.code or "").strip().lower()
        if norm_code not in CYBER_FILTER_CODES and norm_code != "content_filter_json" and error.policy_detail is None:
            return None
        detail = dict(error.policy_detail) if isinstance(error.policy_detail, Mapping) else {}
        return "provider_content_filter", error.code, detail
    if isinstance(error, ModelOutputError):
        candidates = [
            part for part in (error.rejected_output, error.raw_response)
            if isinstance(part, str) and part.strip()
        ]
        if not candidates and str(error).strip():
            candidates = [str(error)]
        combined = "\n".join(candidates)
        lowered = _normalize_refusal_text(combined)
        explicit_code = str(getattr(error, "code", "") or "").strip().lower()
        explicit_flag = bool(getattr(error, "cyber_refusal", False)) or (
            explicit_code in CYBER_FILTER_CODES or explicit_code == "content_filter_json"
        )
        is_flagged_refusal = (
            explicit_flag
            or error.stop_reason == "refusal"
            or any(is_soft_cyber_refusal_text(part) for part in candidates)
            or is_soft_cyber_refusal_text(combined)
            or (is_cyber_policy_rejection(message=combined) if not _has_json_attempt(combined)
                else any(phrase in lowered for phrase in _PROVIDER_REFUSAL_PHRASES))
            or (error.failure_class == "refusal" and any(marker in lowered for marker in _REFUSAL_SAFETY_MARKERS))
        )
        if not is_flagged_refusal:
            return None
        detail = {
            "status_code": None,
            "provider_error_code": explicit_code or error.stop_reason or error.failure_class or "refusal",
            "provider_error_type": error.failure_class,
            "provider_request_id": extract_request_id(combined),
            "provider_message": scrub_provider_text(error.rejected_output or error.raw_response or str(error)) or None,
        }
        return "model_refusal", error.failure_class or "refusal", detail
    return None


def is_cyber_refusal_exception(error: BaseException | None) -> bool:
    """Return ``True`` for any cyber/safety refusal (``ProviderError`` or ``ModelOutputError``)."""
    if error is None:
        return False
    return _classify_exception(error) is not None


def render_wire_prompts(request: ModelRequest | ReviewModelRequest) -> tuple[str, str | None, str]:
    """Return ``(wire_format, system_prompt, user_prompt)`` matching the exact provider wire payload."""
    if isinstance(request, ReviewModelRequest):
        user_prompt = review_user_text(request)
        if request.provider == "anthropic-api":
            return "anthropic_messages", request.guidance_text or None, user_prompt
        if request.provider == "claude-cli":
            return "claude_cli_stdin", None, user_prompt
        return "copilot_user_prompt", None, user_prompt
    wire_format = {"anthropic-api": "anthropic_messages", "claude-cli": "claude_cli_stdin"}.get(
        request.provider, "copilot_user_prompt")
    return wire_format, *plan_wire(request)


def _write_private_bytes(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _append_jsonl_locked(index_path: Path, row: Mapping[str, Any]) -> None:
    index_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(index_path.parent, 0o700)
    except OSError:
        pass
    line = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
    lock = FileLock(index_path.with_suffix(".lock"))
    import time
    deadline = time.monotonic() + 10.0
    while True:
        try:
            lock.__enter__()
            break
        except LockUnavailable:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.005)
    try:
        fd = os.open(str(index_path), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(line)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        lock.__exit__(None, None, None)


def _slug(value: str, *, fallback: str = "unknown") -> str:
    cleaned = _SAFE_SLUG_RE.sub("_", (value or "").strip()).strip("._-")
    return cleaned[:48] or fallback


def _resolve_destination(dispatch: ActiveDispatch | None) -> tuple[Path | None, CallContext | None]:
    from .execution import CallContext

    context = dispatch.context if dispatch is not None and dispatch.context is not None else CallContext.current()
    env_override = os.environ.get(LOG_DIR_ENV, "").strip()
    if context is not None:
        return Path(context.run_root) / "data" / "logs" / "cyber-filter-rejections", context
    if env_override:
        return Path(env_override), None
    return None, None


def record_cyber_filter_rejection(
    request: ModelRequest | ReviewModelRequest,
    error: BaseException,
) -> Path | None:
    """Persist exact wire prompts and metadata when a model call is rejected by a cyber/policy filter."""
    classified = _classify_exception(error)
    if classified is None:
        return None
    rejection_kind, failure_code, policy_detail = classified
    dispatch = _ACTIVE_DISPATCH.get()
    log_dir, context = _resolve_destination(dispatch)
    if log_dir is None:
        return None

    now = datetime.now(timezone.utc)
    timestamp = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    compact_ts = now.strftime("%Y%m%dT%H%M%SZ")
    wire_format, system_prompt, user_prompt = render_wire_prompts(request)
    user_bytes = user_prompt.encode("utf-8")
    system_bytes = system_prompt.encode("utf-8") if system_prompt is not None else None
    prompt_sha256 = hashlib.sha256(
        canonical_json({"system_prompt": system_prompt, "user_prompt": user_prompt, "wire_format": wire_format})
    ).hexdigest()
    request_sha256 = (
        dispatch.request_sha256
        if dispatch is not None
        else hashlib.sha256(canonical_json(asdict(request))).hexdigest()
    )
    guidance_sha256 = (
        dispatch.guidance_sha256
        if dispatch is not None
        else (
            request.guidance_bundle_sha256
            if isinstance(request, ReviewModelRequest)
            else str(request.summary.get("guidance_bundle_sha256") or "")
        )
    )
    invocation_id = dispatch.invocation_id if dispatch is not None else uuid4().hex
    job_id = context.job_id if context is not None else "standalone"
    rejection_id = f"{compact_ts}-{_slug(job_id)}-{invocation_id[:12]}"

    events_dir = log_dir / "events"
    record_rel = f"events/{rejection_id}.json"
    prompt_rel = f"events/{rejection_id}.prompt.txt"
    system_rel = f"events/{rejection_id}.system.txt" if system_bytes is not None else None

    _write_private_bytes(log_dir / prompt_rel, user_bytes)
    if system_bytes is not None and system_rel is not None:
        _write_private_bytes(log_dir / system_rel, system_bytes)

    cell_id = request.cell_id if isinstance(request, ReviewModelRequest) and request.cell_id else None
    stack_profile = request.stack_profile if isinstance(request, ReviewModelRequest) else None
    record: dict[str, Any] = {
        "schema": RECORD_SCHEMA,
        "rejection_id": rejection_id,
        "timestamp": timestamp,
        "rejection_kind": rejection_kind,
        "error_class": type(error).__name__,
        "failure_code": failure_code,
        "stop_reason": getattr(error, "stop_reason", None),
        "run_id": context.run_id if context is not None else None,
        "job_id": context.job_id if context is not None else None,
        "attempt_id": context.attempt_id if context is not None else None,
        "step_id": context.step_id if context is not None else None,
        "task_id": context.task_id if context is not None else None,
        "package_id": context.package_id if context is not None else None,
        "lane": context.lane if context is not None else None,
        "batch_id": context.batch_id if context is not None else None,
        "build_unit_id": context.build_unit_id if context is not None else None,
        "case_id": context.case_id if context is not None else None,
        "cell_id": cell_id,
        "execution_id": dispatch.execution_id if dispatch is not None else None,
        "invocation_id": invocation_id,
        "sequence": dispatch.sequence if dispatch is not None else None,
        "retry_count": dispatch.retry_count if dispatch is not None else 0,
        "retry_reason": dispatch.retry_reason if dispatch is not None else None,
        "provider": request.provider,
        "model": request.model,
        "reasoning": request.reasoning,
        "response_schema": request.schema,
        "role": request.role,
        "persona": request.persona,
        "stack_profile": stack_profile,
        "request_sha256": request_sha256,
        "guidance_bundle_sha256": guidance_sha256 or None,
        "prompt_sha256": prompt_sha256,
        "wire_format": wire_format,
        "user_prompt_bytes": len(user_bytes),
        "system_prompt_bytes": len(system_bytes) if system_bytes is not None else 0,
        "policy_detail": {
            "status_code": policy_detail.get("status_code"),
            "provider_error_code": policy_detail.get("provider_error_code"),
            "provider_error_type": policy_detail.get("provider_error_type"),
            "provider_request_id": policy_detail.get("provider_request_id"),
            "provider_message": policy_detail.get("provider_message"),
        },
        "files": {
            "prompt_path": prompt_rel,
            "system_prompt_path": system_rel,
        },
        "exact_prompt": {
            "system_prompt": system_prompt,
            "user_prompt": user_prompt,
        },
    }
    record_path = log_dir / record_rel
    _write_private_bytes(record_path, json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8") + b"\n")

    index_entry: dict[str, Any] = {
        "schema": INDEX_SCHEMA,
        "rejection_id": rejection_id,
        "timestamp": timestamp,
        "rejection_kind": rejection_kind,
        "failure_code": failure_code,
        "run_id": record["run_id"],
        "job_id": record["job_id"],
        "attempt_id": record["attempt_id"],
        "step_id": record["step_id"],
        "task_id": record["task_id"],
        "cell_id": cell_id,
        "package_id": record["package_id"],
        "lane": record["lane"],
        "invocation_id": invocation_id,
        "provider": request.provider,
        "model": request.model,
        "reasoning": request.reasoning,
        "role": request.role,
        "persona": request.persona,
        "response_schema": request.schema,
        "status_code": record["policy_detail"]["status_code"],
        "provider_error_code": record["policy_detail"]["provider_error_code"],
        "provider_request_id": record["policy_detail"]["provider_request_id"],
        "provider_message": record["policy_detail"]["provider_message"],
        "request_sha256": request_sha256,
        "guidance_bundle_sha256": record["guidance_bundle_sha256"],
        "prompt_sha256": prompt_sha256,
        "user_prompt_bytes": record["user_prompt_bytes"],
        "system_prompt_bytes": record["system_prompt_bytes"],
        "record_path": record_rel,
        "prompt_path": prompt_rel,
        "system_prompt_path": system_rel,
    }
    _append_jsonl_locked(log_dir / "index.jsonl", index_entry)

    if context is not None:
        from appsec_review.observability.events import PipelineLog

        rel_base = "data/logs/cyber-filter-rejections"
        PipelineLog(context.run_root).write(
            EVENT_TYPE,
            run_id=context.run_id,
            job_id=context.job_id,
            attempt_id=context.attempt_id,
            step_id=None if context.step_id == "-" else context.step_id,
            task_id=None if context.task_id == "-" else context.task_id,
            level="WARNING",
            message="model call rejected by provider cybersecurity or content policy filter",
            details={
                "rejection_id": rejection_id,
                "rejection_kind": rejection_kind,
                "failure_code": failure_code,
                "provider": request.provider,
                "model": request.model,
                "reasoning_level": request.reasoning,
                "role": request.role,
                "persona": request.persona,
                "response_schema": request.schema,
                "cell_id": cell_id,
                "package_id": context.package_id,
                "lane": context.lane,
                "execution_id": record["execution_id"],
                "invocation_id": invocation_id,
                "status_code": record["policy_detail"]["status_code"],
                "provider_error_code": record["policy_detail"]["provider_error_code"],
                "provider_request_id": record["policy_detail"]["provider_request_id"],
                "request_sha256": request_sha256,
                "guidance_bundle_sha256": record["guidance_bundle_sha256"],
                "prompt_sha256": prompt_sha256,
                "user_prompt_bytes": record["user_prompt_bytes"],
                "system_prompt_bytes": record["system_prompt_bytes"],
                "record_path": f"{rel_base}/{record_rel}",
                "prompt_path": f"{rel_base}/{prompt_rel}",
                "system_prompt_path": f"{rel_base}/{system_rel}" if system_rel is not None else None,
            },
        )
    return record_path


def _resolve_routing_destination(dispatch: ActiveDispatch | None) -> tuple[Path | None, CallContext | None]:
    from .execution import CallContext

    context = dispatch.context if dispatch is not None and dispatch.context is not None else CallContext.current()
    env_override = os.environ.get(ROUTING_LOG_DIR_ENV, "").strip()
    if env_override:
        return Path(env_override), context
    if context is not None:
        return Path(context.run_root) / "data" / "logs" / "copilot-routing-rejections", context
    return None, None


def record_copilot_routing_rejection(
    request: ModelRequest | ReviewModelRequest,
    error: BaseException,
) -> Path | None:
    """Persist exact wire prompts and metadata (0700/0600) when Copilot rejects routing or prompt budget."""
    from .errors import CopilotRoutingError

    if not isinstance(error, CopilotRoutingError):
        return None
    dispatch = _ACTIVE_DISPATCH.get()
    log_dir, context = _resolve_routing_destination(dispatch)
    if log_dir is None:
        return None

    now = datetime.now(timezone.utc)
    timestamp = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    compact_ts = now.strftime("%Y%m%dT%H%M%SZ")
    wire_format, system_prompt, user_prompt = render_wire_prompts(request)
    user_bytes = user_prompt.encode("utf-8")
    system_bytes = system_prompt.encode("utf-8") if system_prompt is not None else None
    prompt_sha256 = hashlib.sha256(
        canonical_json({"system_prompt": system_prompt, "user_prompt": user_prompt, "wire_format": wire_format})
    ).hexdigest()
    request_sha256 = (
        dispatch.request_sha256
        if dispatch is not None
        else hashlib.sha256(canonical_json(asdict(request))).hexdigest()
    )
    guidance_sha256 = (
        dispatch.guidance_sha256
        if dispatch is not None
        else (
            request.guidance_bundle_sha256
            if isinstance(request, ReviewModelRequest)
            else str(request.summary.get("guidance_bundle_sha256") or "")
        )
    )
    invocation_id = dispatch.invocation_id if dispatch is not None else uuid4().hex
    job_id = context.job_id if context is not None else "standalone"
    rejection_id = f"{compact_ts}-{_slug(job_id)}-{invocation_id[:12]}"

    record_rel = f"events/{rejection_id}.json"
    prompt_rel = f"events/{rejection_id}.prompt.txt"
    system_rel = f"events/{rejection_id}.system.txt" if system_bytes is not None else None
    _write_private_bytes(log_dir / prompt_rel, user_bytes)
    if system_bytes is not None and system_rel is not None:
        _write_private_bytes(log_dir / system_rel, system_bytes)

    cell_id = request.cell_id if isinstance(request, ReviewModelRequest) and request.cell_id else None
    stack_profile = request.stack_profile if isinstance(request, ReviewModelRequest) else None
    detail = dict(error.provider_detail) if isinstance(error.provider_detail, Mapping) else {}
    record: dict[str, Any] = {
        "schema": ROUTING_RECORD_SCHEMA,
        "rejection_id": rejection_id,
        "timestamp": timestamp,
        "routing_reason": error.code,
        "error_class": type(error).__name__,
        "error_message": scrub_provider_text(str(error)) or str(error)[:2048],
        "requested_model": request.model,
        "served_model": error.served_model,
        "provider": request.provider,
        "reasoning": request.reasoning,
        "response_schema": request.schema,
        "role": request.role,
        "persona": request.persona,
        "stack_profile": stack_profile,
        "turn_index": getattr(request, "turn_index", None),
        "max_input_tokens": getattr(request, "max_input_tokens", None),
        "max_output_tokens": getattr(request, "max_output_tokens", None),
        "run_id": context.run_id if context is not None else None,
        "job_id": context.job_id if context is not None else None,
        "attempt_id": context.attempt_id if context is not None else None,
        "step_id": context.step_id if context is not None else None,
        "task_id": context.task_id if context is not None else None,
        "package_id": context.package_id if context is not None else None,
        "lane": context.lane if context is not None else None,
        "batch_id": context.batch_id if context is not None else None,
        "build_unit_id": context.build_unit_id if context is not None else None,
        "case_id": context.case_id if context is not None else None,
        "cell_id": cell_id,
        "execution_id": dispatch.execution_id if dispatch is not None else None,
        "invocation_id": invocation_id,
        "sequence": dispatch.sequence if dispatch is not None else None,
        "retry_count": dispatch.retry_count if dispatch is not None else 0,
        "retry_reason": dispatch.retry_reason if dispatch is not None else None,
        "request_sha256": request_sha256,
        "guidance_bundle_sha256": guidance_sha256 or None,
        "prompt_sha256": prompt_sha256,
        "wire_format": wire_format,
        "user_prompt_bytes": len(user_bytes),
        "system_prompt_bytes": len(system_bytes) if system_bytes is not None else 0,
        "provider_detail": detail,
        "usage": dict(error.usage) if isinstance(error.usage, dict) else None,
        "files": {
            "prompt_path": prompt_rel,
            "system_prompt_path": system_rel,
        },
        "exact_prompt": {
            "system_prompt": system_prompt,
            "user_prompt": user_prompt,
        },
    }
    record_path = log_dir / record_rel
    _write_private_bytes(record_path, json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8") + b"\n")

    index_entry: dict[str, Any] = {
        "schema": ROUTING_INDEX_SCHEMA,
        "rejection_id": rejection_id,
        "timestamp": timestamp,
        "routing_reason": error.code,
        "provider": request.provider,
        "model": request.model,
        "served_model": error.served_model,
        "reasoning": request.reasoning,
        "role": request.role,
        "persona": request.persona,
        "response_schema": request.schema,
        "enforced_prompt_limit": detail.get("enforced_prompt_limit"),
        "expected_prompt_limit": detail.get("expected_prompt_limit"),
        "run_id": record["run_id"],
        "job_id": record["job_id"],
        "attempt_id": record["attempt_id"],
        "step_id": record["step_id"],
        "task_id": record["task_id"],
        "cell_id": cell_id,
        "package_id": record["package_id"],
        "lane": record["lane"],
        "invocation_id": invocation_id,
        "request_sha256": request_sha256,
        "guidance_bundle_sha256": record["guidance_bundle_sha256"],
        "prompt_sha256": prompt_sha256,
        "user_prompt_bytes": record["user_prompt_bytes"],
        "system_prompt_bytes": record["system_prompt_bytes"],
        "record_path": record_rel,
        "prompt_path": prompt_rel,
        "system_prompt_path": system_rel,
    }
    _append_jsonl_locked(log_dir / "index.jsonl", index_entry)
    return record_path


def observe_inference_exception(
    request: ModelRequest | ReviewModelRequest,
    error: BaseException,
) -> Path | None:
    """Fail-safe central hook invoked by ``appsec_review.inference.infer`` on failed calls."""
    dispatch = _ACTIVE_DISPATCH.get()
    observed = _OBSERVED_DISPATCH_KEYS.get()
    obs_key = f"{dispatch.invocation_id}:{type(error).__name__}" if dispatch is not None else None
    if obs_key is not None and observed is not None and obs_key in observed:
        return None
    try:
        recorded = record_cyber_filter_rejection(request, error)
        if recorded is not None:
            if obs_key is not None and observed is not None:
                observed.add(obs_key)
            return recorded
        routed = record_copilot_routing_rejection(request, error)
        if routed is not None and obs_key is not None and observed is not None:
            observed.add(obs_key)
        return routed
    except Exception as log_error:
        safety.retain_failure(
            "inference.cyber_filter",
            log_error,
            provider=request.provider,
            model=request.model,
        )
        return None
