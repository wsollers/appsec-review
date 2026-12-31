"""The findings of the review, and the part of each one that the judging agent may see.

A finding has two halves that never meet before the answers are in: the brief (its text and its
places in the source), which goes to the agent, and what the review itself concluded, which only
the publishing step reads. The filtered issue stream decides which findings are judged; the severity and
the reachability it goes by aren't part of the brief.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
import json
import re
from typing import Any

from appsec_review.config.timeouts import retrieval_limits
from appsec_review.jobs.accepted_review import open_source_context_core
from appsec_review.jobs.artifacts import CLAIM_LEDGER, INDEPENDENT_CLUB_VERIFICATION, REVIEW_INDEX_MANIFEST
from appsec_review.jobs.job_lean_finding_verification.candidates import normalize_target_path, parse_locator
from appsec_review.review.issue_stream import filtered_issues
from appsec_review.review.models import IntegrityError
from appsec_review.runtime.artifacts import completed_instances
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.selection import missing_producer_reason, producer_is_disabled

#: The review publishes the check of the club's findings, so this job doesn't read the club itself.
CLUB = "job_independent_review_club"

MAX_LOCATIONS = 24
WITHHELD = "[withheld]"

#: Not findings about the target, or already judged under another identity.
NOT_JUDGED_STATES = frozenset({"duplicate", "out_of_scope", "coverage_gap"})
#: The count, beside those states, of the findings that don't go on to the later stages.
NOT_IN_STREAM = "not_in_filtered_stream"

_TOOLS = (
    "actionlint", "addresssanitizer", "bandit", "cbmc", "checkov", "clang-static-analyzer", "clang static analyzer",
    "clang-tidy", "codeql", "coverity", "cppcheck", "esbmc", "flawfinder", "gitleaks", "grype", "hadolint", "kics",
    "mobsfscan", "osv-scanner", "semgrep", "sonarqube", "tfsec", "trivy", "zizmor",
)
_REVIEWERS = (r"(?:review(?:er)?s?|panel|club|judges?|verifiers?|scanners?|analy[sz]ers?|sast|hunters?|auditors?|"
              r"sanitizers?|lean|proofs?|poc)")
_LEVEL = r"(?:critical|high|medium|moderate|low|informational)"
_NOT_CODE = r"(?!\s+(?:order|half|bits?|bytes?|nibbles?|words?|address(?:es)?|memory|sections?|regions?|water)\b)"
_HIDDEN = tuple(re.compile(pattern, flags) for pattern, flags in (
    (r"\b(?:" + "|".join(re.escape(name) for name in _TOOLS) + r")\b(?:\s+(?:rule|query|check)\s+[\w./:-]+)?", re.I),
    (r"\bInfer\b(?=\s+(?:report|flag|find|found|warn|alert|result))|\bby\s+Infer\b", 0),
    (r"\bLean(?:\s?4)?\b(?=\s+(?:proof|kernel|theorem|counterexample|result|verif|refut|prove|show|confirm))"
     r"|\bby\s+Lean(?:\s?4)?\b", 0),
    (r"\bCVSS(?::[\w./:]+|(?:\s*v?\d(?:\.\d)?)?(?:\s*(?:base\s+)?score)?(?:\s*(?:of|is|[:=]))?\s*\d+(?:\.\d+)?)?", re.I),
    (r"\b" + _LEVEL + r"[\s-]+(?:severity|confidence|priority(?!\s+(?:packets?|messages?|requests?|events?|threads?|tasks?|"
     r"jobs?|process(?:es)?|queues?|interrupts?|work)\b))\b", re.I),
    (r"\b(?:severity|priority|confidence)(?:\s+(?:is|of|rating|score))?\s*[:=]?\s*"
     r"(?:critical|high|medium|moderate|low|informational|\d+(?:\.\d+)?)\b", re.I),
    (r"\b(?:rat(?:es|ed|ing)|rank(?:s|ed)|scor(?:es|ed)|grad(?:es|ed)|classif(?:ies|ied)|triaged|assess(?:es|ed)|"
     r"consider(?:s|ed)|deem(?:s|ed)|mark(?:s|ed))\s+(?:(?:it|this|that|these|them|the\s+\w+)\s+)?(?:as\s+|at\s+|to\s+be\s+)?"
     r"(?:an?\s+)?" + _LEVEL + r"\b" + _NOT_CODE, re.I),
    (r"\b" + _LEVEL + r"[\s-]+(?:risk|vulnerabilit(?:y|ies)|issues?|findings?|bugs?|flaws?|defects?)\b", re.I),
    (r"\b(?:true|false)[\s-]+positives?\b", re.I),
    (r"\b(?:independently\s+)?(?:confirmed|corroborated|verified|refuted|contradicted|supported|disputed|rejected|"
     r"flagged|reported|found|detected|identified)\s+by\s+(?:the\s+|an?\s+|our\s+)?(?:[\w-]+\s+){0,3}?"
     + _REVIEWERS + r"\b", re.I),
    (r"\basr:[a-z_]+:[\w.:-]+", 0),
    (r"\bjob_[a-z0-9_]+\b", 0),
    (r"\b(?:claim|proposition|package|cell|run)[-_:](?:[a-z]+[-_:])*[0-9a-f]{8,}\b", re.I),
))


@dataclass(frozen=True, slots=True)
class Finding:
    claim_id: str
    brief: Mapping[str, Any]
    withheld_terms: int
    ledger_state: str | None
    club_state: str | None


@dataclass(slots=True)
class _Draft:
    text: dict[str, Any] = field(default_factory=dict)
    ledger_state: str | None = None
    club_state: str | None = None
    entities: list[str] = field(default_factory=list)
    places: list[tuple[str, tuple[int, int] | None]] = field(default_factory=list)


def hide(text: Any, known_ids: Iterable[str] = ()) -> tuple[str, int]:
    """The text without the names of tools, severities, verdicts and run identities."""
    value, count = str(text or "").strip(), 0
    for known in known_ids:
        if known and known in value:
            count += value.count(known)
            value = value.replace(known, WITHHELD)
    for pattern in _HIDDEN:
        value, found = pattern.subn(WITHHELD, value)
        count += found
    return value, count


def _documents(job: JobContext, artifact: Any, gap: Callable[[str], None]) -> Iterable[tuple[str, Any]]:
    try:
        items = job.inputs(artifact)
    except FileNotFoundError:
        return
    for item in items:
        name = item.path.name
        if not name.endswith((".json", ".jsonl")):
            continue
        try:
            text = item.path.read_text(encoding="utf-8")
            value = ([json.loads(line) for line in text.splitlines() if line.strip()]
                     if name.endswith(".jsonl") else json.loads(text))
        except (OSError, ValueError) as exc:
            gap(f"{artifact.name}/{name} could not be read: {type(exc).__name__}")
            continue
        yield name, value


def _rows(value: Any) -> list[Mapping[str, Any]]:
    return [row for row in value if isinstance(row, Mapping)] if isinstance(value, list) else []


def _keep_text(draft: _Draft, claim: Mapping[str, Any]) -> None:
    for key in ("statement", "preconditions", "security_predicate", "weakness_cwe"):
        if not draft.text.get(key) and claim.get(key):
            draft.text[key] = claim[key]
    for entity in claim.get("affected_entities") or ():
        _keep_place(draft, entity)


def _keep_place(draft: _Draft, locator: Any, *, lines: bool = True) -> None:
    if not isinstance(locator, str):
        return
    if locator.startswith("asr:"):
        if not locator.startswith("asr:binary_") and locator not in draft.entities:
            draft.entities.append(locator)
        return
    path, span = parse_locator(locator)
    if path is not None:
        draft.places.append((path, span if lines else None))


def _keep_relation(draft: _Draft, relation: Mapping[str, Any]) -> None:
    """Only the place a claim is about; what else the review relates to it stays out."""
    if relation.get("kind") not in (None, "", "supports", "qualifies"):
        return
    if relation.get("predicate") not in (None, "", "affected_construct"):
        return
    before = len(draft.places)
    _keep_place(draft, relation.get("locator"), lines=relation.get("entity_kind") != "source_file")
    if len(draft.places) == before:
        _keep_place(draft, relation.get("entity_id"))


def _read_ledger(job: JobContext, drafts: dict[str, _Draft], gap: Callable[[str], None]) -> None:
    for name, value in _documents(job, CLAIM_LEDGER, gap):
        if not name.endswith(".jsonl"):
            continue
        for event in _rows(value):
            body = event.get("body") if isinstance(event.get("body"), Mapping) else {}
            kind = event.get("kind")
            if kind == "claim_proposed" and isinstance(body.get("claim"), Mapping):
                claim = body["claim"]
                claim_id = str(claim.get("claim_id") or "")
                if claim_id and claim_id not in drafts:
                    draft = drafts[claim_id] = _Draft(ledger_state=str(claim.get("state") or "proposed"))
                    _keep_text(draft, claim)
            elif kind == "state_transition":
                draft = drafts.get(str(event.get("subject_id") or ""))
                if draft is not None and isinstance(body.get("to_state"), str):
                    draft.ledger_state = body["to_state"]
            elif kind == "relation_added" and isinstance(body.get("relation"), Mapping):
                draft = drafts.get(str(body["relation"].get("claim_id") or ""))
                if draft is not None:
                    _keep_relation(draft, body["relation"])


def _read_club(job: JobContext, drafts: dict[str, _Draft], gap: Callable[[str], None]) -> None:
    states: dict[str, str] = {}
    ids: dict[str, str] = {}             # the report's claim id of each proposition; the club's own can belong to a lane's claim
    texts: list[Mapping[str, Any]] = []
    for _name, value in _documents(job, INDEPENDENT_CLUB_VERIFICATION, gap):
        if not isinstance(value, Mapping):
            continue
        for row in _rows(value.get("propositions")):
            if row.get("claim_id"):
                states[str(row["claim_id"])] = str(row.get("state") or "proposed")
                if row.get("proposition_id"):
                    ids[str(row["proposition_id"])] = str(row["claim_id"])
                texts.append({**row, "weakness_cwe": row.get("weakness_cwe") or row.get("cwe_id"),
                              "relations": row.get("resolved_relations")})
        for row in _rows(value.get("items")):
            claim = row.get("claim") if isinstance(row.get("claim"), Mapping) else row
            if claim.get("claim_id"):
                proposition = row.get("proposition") if isinstance(row.get("proposition"), Mapping) else row
                texts.append({**claim, "proposition_id": proposition.get("proposition_id"), "relations": row.get("relations")})
    for row in texts:
        claim_id = ids.get(str(row.get("proposition_id") or ""), str(row["claim_id"]))
        if claim_id not in drafts and claim_id not in states:
            continue
        draft = drafts.setdefault(claim_id, _Draft())
        draft.club_state = states.get(claim_id, draft.club_state)
        _keep_text(draft, row)
        for relation in _rows(row.get("relations")):
            _keep_relation(draft, relation)


def index_manifest(job: JobContext) -> Any:
    """The accepted index manifest of this run, or None."""
    if job.input_manifest_path is not None and job.input_manifest_path.is_file():
        return job.input_manifest_path
    try:
        items = job.inputs(REVIEW_INDEX_MANIFEST)
    except FileNotFoundError:
        return None
    return items[0].path if items else None


def _entity_places(job: JobContext, drafts: Mapping[str, _Draft],
                   gap: Callable[[str], None]) -> dict[str, tuple[str, tuple[int, int] | None]]:
    wanted = sorted({entity for draft in drafts.values() for entity in draft.entities})
    manifest = index_manifest(job) if wanted else None
    if manifest is None:
        if wanted:
            gap("the places of the findings could not be resolved: the run has no index manifest")
        return {}
    found: dict[str, tuple[str, tuple[int, int] | None]] = {}
    failed: list[str] = []
    try:
        core = open_source_context_core(job.run_root, manifest, limits=retrieval_limits(job))
    except Exception as exc:  # noqa: BLE001  # a finding can be judged without its exact place
        gap(f"the places of the findings could not be resolved: {type(exc).__name__}")
        return {}
    try:
        for entity in wanted:
            try:
                rows = core.find(identity=entity, limit=1).get("results") or ()
            except Exception as exc:  # noqa: BLE001
                failed.append(type(exc).__name__)
                continue
            location = rows[0].get("location") if rows and isinstance(rows[0], Mapping) else None
            path = normalize_target_path(str(location.get("path") or "")) if isinstance(location, Mapping) else None
            if path is None:
                continue
            start, end = location.get("start_line"), location.get("end_line")
            lines = (start, end) if type(start) is int and type(end) is int and 1 <= start <= end else None
            found[entity] = (path, None if rows[0].get("kind") == "source_file" else lines)
    finally:
        core.close()
    if failed:
        gap(f"{len(failed)} of {len(wanted)} places of findings could not be looked up: "
            f"{', '.join(sorted(set(failed)))}")
    return found


def _weakness(value: Any) -> str:
    match = re.search(r"(?<!\d)\d{1,9}(?!\d)", str(value or ""))
    return f"CWE-{int(match.group())}" if match else ""


def _brief(draft: _Draft, places: Iterable[tuple[str, tuple[int, int] | None]],
           known_ids: Iterable[str]) -> tuple[dict[str, Any], int]:
    """An allow-list: nothing reaches the agent that is not named here."""
    known = tuple(known_ids)
    statement, hidden = hide(draft.text.get("statement"), known)
    predicate, more = hide(draft.text.get("security_predicate"), known)
    hidden += more
    raw = draft.text.get("preconditions")
    preconditions = []
    for item in ([raw] if isinstance(raw, str) else raw if isinstance(raw, list) else ()):
        text, more = hide(item, known)
        hidden += more
        if text:
            preconditions.append(text)
    exact = {path for path, lines in places if lines is not None}
    unique = list(dict.fromkeys(
        (path, lines) for path, lines in places if lines is not None or path not in exact))
    return {
        "statement": statement,
        "preconditions": preconditions,
        "violated_property": predicate,
        "weakness": _weakness(draft.text.get("weakness_cwe")),
        "places": [{"path": path, **({"start_line": lines[0], "end_line": lines[1]} if lines else {})}
                   for path, lines in unique[:MAX_LOCATIONS]],
    }, hidden


def _that_go_on(job: JobContext, gap: Callable[[str], None]) -> set[str]:
    try:
        return {issue.issue_id for issue in filtered_issues(job)}
    except (IntegrityError, KeyError, OSError, TypeError, ValueError) as exc:
        gap(f"no finding was judged: the filtered issue stream could not be read: {type(exc).__name__}: {exc}")
        return set()


def _names(job: JobContext, artifact: Any) -> set[str]:
    try:
        return {item.relative_path for item in job.inputs(artifact)}
    except FileNotFoundError:
        return set()


def _name_what_is_missing(job: JobContext, gap: Callable[[str], None]) -> None:
    """A gap for the review and one for the club when its findings aren't there, but none for one that is switched off."""
    review = CLAIM_LEDGER.job
    reviewed = bool(completed_instances(job.run_root, review))
    if not _names(job, CLAIM_LEDGER) and not producer_is_disabled(job, review):
        gap("no finding of the review was judged: "
            + (f"{review} published no claim ledger" if reviewed else missing_producer_reason(job, review)))
    if "report.json" in _names(job, INDEPENDENT_CLUB_VERIFICATION) or producer_is_disabled(job, CLUB):
        return
    if not completed_instances(job.run_root, CLUB):
        gap(f"no finding of the independent club was judged: {missing_producer_reason(job, CLUB)}")
    elif reviewed:
        gap(f"no finding of the independent club was judged: {review} published no check of them")


def load_findings(job: JobContext, gap: Callable[[str], None]) -> tuple[list[Finding], dict[str, int]]:
    """The findings that go on to the later stages, one per claim, and how many were left out for which reason."""
    _name_what_is_missing(job, gap)
    drafts: dict[str, _Draft] = {}
    _read_ledger(job, drafts, gap)
    _read_club(job, drafts, gap)
    goes_on = _that_go_on(job, gap) if drafts else set()
    left_out: dict[str, int] = {}
    for claim_id, draft in list(drafts.items()):
        state = draft.ledger_state or draft.club_state or "proposed"
        if state in NOT_JUDGED_STATES or claim_id not in goes_on:
            reason = state if state in NOT_JUDGED_STATES else NOT_IN_STREAM
            left_out[reason] = left_out.get(reason, 0) + 1
            del drafts[claim_id]
    located = _entity_places(job, drafts, gap)
    findings = []
    for claim_id, draft in sorted(drafts.items()):
        if not str(draft.text.get("statement") or "").strip():
            gap(f"finding {claim_id} has no text to judge")
            left_out["no_text"] = left_out.get("no_text", 0) + 1
            continue
        places = [*draft.places, *(located[entity] for entity in draft.entities if entity in located)]
        brief, hidden = _brief(draft, places, (claim_id, job.run_id, *draft.entities))
        findings.append(Finding(claim_id, brief, hidden, draft.ledger_state, draft.club_state))
    return findings, dict(sorted(left_out.items()))
