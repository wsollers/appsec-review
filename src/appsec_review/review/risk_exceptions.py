"""Apply the operator's accepted risks: the one matcher used by the review, the reports and the post-filter.

An active exception keeps a known, accepted finding out of model work and out of the reports; it never
changes the evidence, deletes anything or says a finding is safe. Every hidden item is listed in
``risk-exceptions.json`` with the entry that covers it. When the entry expires, the finding returns with a
marker (docs/operations/risk-exceptions.md). A fact that cannot be established never matches, so doubt is
always reported.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import datetime
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from appsec_review.config.risk_exceptions import RiskException, RiskExceptions, parse_date
from appsec_review.path_globs import matches as glob_matches
from appsec_review.review.lead_triage_rules import match_binary_hardening_rule
from appsec_review.review.models import IntegrityError

if TYPE_CHECKING:
    from appsec_review.review.lead_families import ExcludedLead, Lead
    from appsec_review.review.scope import AcceptedScope

SCHEMA = "appsec-review/risk-exceptions/1"
# The disposition name finding metrics already use for the same decision (observability/findings/contracts.py).
ACCEPTED_RISK = "accepted_risk"
RECORD_NAME = "risk-exceptions.json"
RECORD_MARKDOWN = "risk-exceptions.md"
LIMITATION_ID = "risk_exceptions_active"
MAX_TITLE = 200
Subjects = tuple[tuple[str, ...], ...]


# ------------------------------------------------------------------------------------- the matcher

@dataclass(frozen=True)
class Fact:
    """What is known about one lead, finding or proposition.

    ``origins`` are the scanner results it was built from, as (scanner, names of the rule). ``subjects`` are
    the files it is about, each a tuple of the names that file goes by.
    """

    origins: tuple[tuple[str, frozenset[str]], ...] = ()
    cwes: frozenset[str] = frozenset()
    subjects: Subjects | Callable[[], Subjects] = ()
    fingerprint: Callable[[], str | None] | None = None

    def subject_names(self) -> Subjects:
        return self.subjects() if callable(self.subjects) else self.subjects


def rule_names(scanner: str, rule_id: str) -> frozenset[str]:
    """The scanner's own rule id and, where the review knows one, its canonical rule key."""
    rule = match_binary_hardening_rule(scanner, rule_id)
    return frozenset({rule_id} if rule is None else {rule_id, rule.key})


def _normal(path: str) -> str:
    text = path.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


def _in_scope(names: Iterable[str], patterns: Sequence[str]) -> bool:
    for name in map(_normal, names):
        base = name.rsplit("/", 1)[-1]
        if any(glob_matches(name if "/" in pattern else base, pattern) for pattern in patterns):
            return True
    return False


def entry_matches(entry: RiskException, fact: Fact) -> bool:
    """Whether every kind of criterion the entry gives holds for the fact.

    Every scanner result behind a finding, and every file it is about, must be covered: a finding that
    also rests on something the entry does not name is still reported.
    """
    if entry.scanners and not (fact.origins and all(scanner in entry.scanners for scanner, _ in fact.origins)):
        return False
    if entry.rules and not (fact.origins and all(names & set(entry.rules) for _, names in fact.origins)):
        return False
    if entry.cwes and not fact.cwes & set(entry.cwes):
        return False
    if entry.paths:
        subjects = fact.subject_names()
        if not subjects or not all(_in_scope(names, entry.paths) for names in subjects):
            return False
    if entry.fingerprints:
        return fact.fingerprint is not None and fact.fingerprint() in entry.fingerprints
    return True


@dataclass(frozen=True)
class Decision:
    active: tuple[RiskException, ...] = ()
    expired: RiskException | None = None

    @property
    def hidden(self) -> bool:
        return bool(self.active)


@dataclass(frozen=True)
class ExceptionPolicy:
    """The list as it applies to one run on one evaluation date."""

    exceptions: RiskExceptions
    as_of: str
    as_of_source: str

    def status(self, entry: RiskException) -> str:
        if self.exceptions.product is not None and entry.product != self.exceptions.product:
            return "other_product"
        return "expired" if entry.expires_on < self.as_of else "active"

    def decide(self, fact: Fact) -> Decision:
        active, expired = [], []
        for entry in self.exceptions.entries:
            status = self.status(entry)
            if status != "other_product" and entry_matches(entry, fact):
                (active if status == "active" else expired).append(entry)
        if active:
            return Decision(tuple(active))
        return Decision(expired=max(expired, key=lambda item: (item.expires_on, item.id)) if expired else None)

    def view(self) -> dict[str, Any]:
        return {"as_of": self.as_of, "as_of_source": self.as_of_source, "exceptions": self.exceptions.view()}

    @classmethod
    def from_view(cls, value: Mapping[str, Any]) -> ExceptionPolicy:
        return cls(RiskExceptions.from_view(value["exceptions"]), parse_date(value["as_of"], "as_of"),
                   str(value["as_of_source"]))


def run_date(run_root: Path) -> str:
    """The run's own recorded start date (``run.json``), written once and kept by every re-execution."""
    from appsec_review.runtime.artifacts import run_metadata_path

    try:
        created = json.loads(run_metadata_path(Path(run_root)).read_text(encoding="utf-8"))["created_at"]
        moment = datetime.datetime.fromisoformat(str(created).replace("Z", "+00:00"))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise IntegrityError("risk exceptions need an evaluation date: the run records no created_at date, "
                             "and the list sets no evaluation_date") from exc
    if moment.tzinfo is not None:
        moment = moment.astimezone(datetime.timezone.utc)
    return moment.date().isoformat()


def policy_for(exceptions: RiskExceptions | None, run_root: Path) -> ExceptionPolicy | None:
    if exceptions is None:
        return None
    if exceptions.evaluation_date is not None:
        return ExceptionPolicy(exceptions, exceptions.evaluation_date, "risk_exceptions.evaluation_date")
    return ExceptionPolicy(exceptions, run_date(run_root), "run.json created_at")


def job_policy(unit: Any) -> ExceptionPolicy | None:
    """The policy of the running job, or ``None`` when the host lists no accepted risks."""
    return policy_for(getattr(unit.job.config, "risk_exceptions", None), unit.job.run_root)


# --------------------------------------------------------------------------------------- the leads

def _artifact_names(entity: Mapping[str, Any]) -> tuple[str, ...]:
    payload = entity.get("payload")
    payload = payload if isinstance(payload, Mapping) else {}
    names = [entity.get("name"), payload.get("path"), payload.get("artifact_path")]
    return tuple(dict.fromkeys(name for name in names if isinstance(name, str) and name))


def _artifact_ids(identities: Iterable[Any]) -> list[str]:
    """The identities that name a built file (an evidence artifact is a tool's own output)."""
    from appsec_review.retrieval.router import identity_kind
    from appsec_review.review.lead_families import ARTIFACT_KINDS

    return sorted({item for item in identities
                   if isinstance(item, str) and identity_kind(item) in ARTIFACT_KINDS - {"evidence_artifact"}})


def _lead_facts(scope: AcceptedScope) -> Callable[[Lead], Fact]:
    from appsec_review.review.lead_families import ARTIFACT_KINDS

    known: dict[str, tuple[str, ...]] = {}

    def artifacts() -> dict[str, tuple[str, ...]]:
        if not known:
            for row in scope.store.entities(scope.producer("post_build_hardening").shards,
                                            kinds=tuple(sorted(ARTIFACT_KINDS))):
                known[row["identity"]] = tuple(dict.fromkeys((*known.get(row["identity"], ()), *_artifact_names(row))))
        return known

    def fact(lead: Lead) -> Fact:
        def subjects() -> Subjects:
            if lead.path is None or lead.family == "post_build_hardening":
                found = [artifacts().get(item, ()) for item in _artifact_ids(target for target, _ in lead.related)]
                if found:
                    return tuple(found)
            return ((lead.path,),) if lead.path else ()

        return Fact(((lead.scanner, rule_names(lead.scanner, lead.rule_id)),), frozenset(lead.rule_cwe), subjects)

    return fact


def partition_leads(scope: AcceptedScope, leads: Iterable[Lead], excluded: Iterable[ExcludedLead],
                    policy: ExceptionPolicy | None) -> tuple[tuple[Lead, ...], tuple[ExcludedLead, ...]]:
    """Move leads under an active exception from the reviewed leads to the excluded ones."""
    from appsec_review.review.lead_families import ExcludedLead

    if policy is None:
        return tuple(leads), tuple(excluded)
    fact, kept, moved = _lead_facts(scope), [], list(excluded)
    for lead in leads:
        decision = policy.decide(fact(lead))
        if decision.hidden:
            detail = "; ".join(f"risk exception {entry.id} until {entry.expires_on}" for entry in decision.active)
            moved.append(ExcludedLead(lead, ACCEPTED_RISK, detail[:500]))
        else:
            kept.append(lead)
    return tuple(kept), tuple(sorted(moved, key=lambda item: item.lead.observation_id))


def lead_rows(scope: AcceptedScope, excluded: Iterable[ExcludedLead], policy: ExceptionPolicy) -> list[dict[str, Any]]:
    """Record rows of the leads :func:`partition_leads` hid."""
    fact, rows = _lead_facts(scope), []
    for item in excluded:
        if item.reason == ACCEPTED_RISK:
            lead = item.lead
            known = fact(lead)
            rows.append({"observation_id": lead.observation_id, "scanner": lead.scanner, "rule_id": lead.rule_id,
                         "files": sorted({names[0] for names in known.subject_names() if names}),
                         "severity": lead.effective_severity, "message": lead.message,
                         "entry_ids": [entry.id for entry in policy.decide(known).active]})
    return rows


# --------------------------------------------------------------------------- the club's propositions

def keep_propositions(propositions: Sequence[Any], area_by_id: Mapping[str, Mapping[str, Any]],
                      policy: ExceptionPolicy | None) -> tuple[list[Any], list[dict[str, Any]]]:
    """Propositions still to verify, and record rows of those an active exception covers.

    The club names no scanner rule, so only an entry with a CWE or paths can match, and only when it covers
    every source file of the proposition's area.
    """
    if policy is None:
        return list(propositions), []
    kept, rows = [], []
    for item in propositions:
        files = [str(path) for path in (area_by_id.get(str(item.area_id)) or {}).get("source_paths") or ()]
        decision = policy.decide(Fact(cwes=frozenset({item.cwe_id}), subjects=tuple((path,) for path in files)))
        if decision.hidden:
            rows.append({"proposition_id": str(item.proposition_id), "cwe": item.cwe_id, "files": sorted(set(files)),
                         "entry_ids": [entry.id for entry in decision.active]})
        else:
            kept.append(item)
    return kept, rows


# ----------------------------------------------------------------------------------- the findings

def _alert_rows(run_root: Path, gate: Mapping[str, Any]) -> dict[str, list[Mapping[str, Any]]]:
    """Accepted scanner alerts by the claim they led to."""
    from appsec_review.jobs.job_final_publication_gate.verify import read_bound_json

    by_claim: dict[str, list[Mapping[str, Any]]] = {}
    reference = (gate.get("inputs") or {}).get("review_handoff")
    if not reference:
        return by_claim
    review = read_bound_json(run_root, reference)
    if not isinstance(review.get("sast_alert_accounting"), Mapping):
        output = ((review.get("outputs") or {}).get("publication.publish_handoff") or {}).get("artifact")
        review = read_bound_json(run_root, output) if isinstance(output, Mapping) else {}
    accounting = review.get("sast_alert_accounting")
    if isinstance(accounting, Mapping):
        for row in read_bound_json(run_root, accounting).get("alerts") or ():
            for claim_id in row.get("claim_ids") or ():
                by_claim.setdefault(claim_id, []).append(row)
    return by_claim


class _Findings:
    """Facts of the gate's packages, resolving locations only for the packages an entry could match."""

    def __init__(self, run_root: Path, gate: Mapping[str, Any]) -> None:
        from appsec_review.jobs.job_final_report_publication.job import bind_gate_render_context

        self.run_root = Path(run_root).resolve()
        self.claims, _ = bind_gate_render_context(
            self.run_root, gate, {"findings": gate["packages"], "verification_backlog": []})
        self.alerts = _alert_rows(self.run_root, gate)
        self._core: Any = None

    @property
    def core(self) -> Any:
        if self._core is None:
            from appsec_review.retrieval.core import RetrievalCore
            self._core = RetrievalCore(self.run_root.parent, self.run_root.name)
        return self._core

    def close(self) -> None:
        if self._core is not None:
            self._core.close()

    def _artifacts(self, identities: Iterable[Any]) -> list[tuple[str, ...]]:
        return [tuple(dict.fromkeys(name for row in self.core.find(identity=identity, limit=20)["results"]
                                    for name in _artifact_names(row)))
                for identity in _artifact_ids(identities)]

    def _alert_subjects(self, row: Mapping[str, Any]) -> list[tuple[str, ...]]:
        if not row.get("path") or row.get("lead_family") == "post_build_hardening":
            related = self.core.trace(identity=str(row["observation_id"]), depth=1)["results"]
            found = self._artifacts(end for item in related for end in (item.get("source_id"), item.get("target_id")))
            if found:
                return found
        return [(str(row["path"]),)] if row.get("path") else [()]

    def fact(self, package: Mapping[str, Any]) -> Fact:
        claim = self.claims.get(package["claim_id"]) or {}
        alerts = self.alerts.get(package["claim_id"], ())
        cited = set(package.get("direct_evidence") or ())
        relations = [row for row in claim.get("relations") or ()
                     if row.get("relation_id") in cited and row.get("kind") == "supports"]

        def subjects() -> Subjects:
            if alerts:
                return tuple(dict.fromkeys(names for row in alerts for names in self._alert_subjects(row)))
            from appsec_review.jobs.job_final_report_publication.job import _locator_to_loc_dict
            files, others = set(), []
            for row in relations:
                parsed = _locator_to_loc_dict(row.get("locator"))
                if parsed is not None and parsed[1]:
                    files.add((str(parsed[0]["path"]),))
                else:
                    others.append(row.get("entity_id"))
            return (*sorted(files), *self._artifacts(others))

        def fingerprint() -> str | None:
            from appsec_review.observability.findings.identity import fingerprint as finding_fingerprint
            from appsec_review.observability.findings.run_adapter import bounded_locations, locate_evidence
            located, _ = locate_evidence(self.core, package, relations)
            if not located:
                return None
            return finding_fingerprint({
                "locations": bounded_locations(located), "weakness_cwe": claim.get("weakness_cwe"),
                "security_predicate": claim.get("security_predicate"), "message": package["title"],
            })["exact"]

        cwe = claim.get("weakness_cwe")
        return Fact(tuple((str(row["scanner"]), rule_names(str(row["scanner"]), str(row["rule_id"])))
                          for row in alerts),
                    frozenset({cwe} if isinstance(cwe, str) else ()), subjects, fingerprint)


@dataclass(frozen=True)
class ExceptionView:
    """What the exceptions hide from one run's reports, and the gate as the reports may show it."""

    policy: ExceptionPolicy
    gate: Mapping[str, Any]
    record: Mapping[str, Any]
    hidden: frozenset[str] = frozenset()         # finding package and claim ids

    @property
    def statement(self) -> str | None:
        return _statement(self.record["summary"])

    def prune(self, document: Any) -> Any:
        """``document`` without the list rows that describe a hidden finding, for certified side records."""
        if not self.hidden:
            return document
        if isinstance(document, Mapping):
            kept = {key: self.prune(value) for key, value in document.items()}
            # Published totals describe the unfiltered list; readers count the rows when they are absent.
            if any(isinstance(document[key], list) and len(kept[key]) != len(document[key]) for key in document):
                kept.pop("counts", None)
                kept.pop("summary", None)
            return kept
        if isinstance(document, list):
            return [self.prune(item) for item in document if not self.describes_hidden(item)]
        return document

    def describes_hidden(self, row: Any) -> bool:
        if not isinstance(row, Mapping):
            return False
        named = row.get("finding") if isinstance(row.get("finding"), Mapping) else {}
        return any(owner.get(key) in self.hidden for owner in (row, named)
                   for key in ("finding_package_id", "claim_id") if isinstance(owner.get(key), str))


def _hidden_count(summary: Mapping[str, int]) -> int:
    return sum(summary[key] for key in ("hidden_findings", "hidden_leads", "hidden_club_propositions"))


def _statement(summary: Mapping[str, int]) -> str | None:
    count, entries = _hidden_count(summary), summary["entries_hiding"]
    if not count:
        return None
    return (f"{count} finding{'s are' if count != 1 else ' is'} covered by {entries} active "
            f"exception{'s' if entries != 1 else ''} and not listed here; see {RECORD_NAME}.")


def build_record(run_id: str, policy: ExceptionPolicy, *, leads: Sequence[Mapping[str, Any]] = (),
                 propositions: Sequence[Mapping[str, Any]] = (), findings: Sequence[Mapping[str, Any]] = (),
                 returned: Sequence[Mapping[str, Any]] = (),
                 returned_without_review: Sequence[Mapping[str, Any]] = ()) -> dict[str, Any]:
    """The exceptions record: every entry with its status and everything it matched."""
    entries = []
    for entry in policy.exceptions.entries:
        status = policy.status(entry)
        matched = {name: [{key: value for key, value in row.items() if key != "entry_ids"}
                          for row in rows if entry.id in row["entry_ids"]]
                   for name, rows in (("findings", findings), ("leads", leads), ("club_propositions", propositions),
                                      ("returned_findings", returned))}
        entries.append({**entry.view(), "status": status, "matched": matched,
                        "unused": status == "active" and not any(matched.values())})
    statuses = Counter(entry["status"] for entry in entries)
    hiding = {identity for rows in (leads, propositions, findings) for row in rows for identity in row["entry_ids"]}
    return {
        "schema": SCHEMA, "run_id": run_id, "disposition": ACCEPTED_RISK,
        "notice": "These items are known and accepted until the date shown. They are not confirmed safe.",
        "policy": policy.view(),
        "summary": {"entries": len(entries), "active": statuses["active"], "expired": statuses["expired"],
                    "other_product": statuses["other_product"],
                    "unused": sum(entry["unused"] for entry in entries), "entries_hiding": len(hiding),
                    "hidden_findings": len(findings), "hidden_leads": len(leads),
                    "hidden_club_propositions": len(propositions), "returned_findings": len(returned)},
        "entries": entries,
        "returned_without_review": list(returned_without_review),
    }


def _cell(value: Any) -> str:
    return " ".join(str("" if value is None else value).replace("|", "\\|").split())


def render_record(record: Mapping[str, Any]) -> str:
    """The small readable view of the record."""
    policy, summary = record["policy"], record["summary"]
    lines = [f"# Accepted risks: {record['run_id']}", "", record["notice"], "",
             f"Evaluated as of {policy['as_of']} ({policy['as_of_source']}). "
             f"{summary['active']} active, {summary['expired']} expired, {summary['unused']} unused.", "",
             "| Entry | Status | Expires | Approved by | Reference | Matched |", "|---|---|---|---|---|---|"]
    for entry in record["entries"]:
        status = "unused" if entry["unused"] else entry["status"].replace("_", " ")
        lines.append("| " + " | ".join(_cell(value) for value in (
            entry["id"], status, entry["expires_on"], entry["approved_by"], entry.get("reference"),
            sum(len(rows) for rows in entry["matched"].values()))) + " |")
    for entry in record["entries"]:
        matched = entry["matched"]
        if not any(matched.values()):
            continue
        lines += ["", f"## {_cell(entry['id'])}", "", _cell(entry["reason"]), ""]
        lines += [f"- Finding {row['finding_package_id']}: {_cell(row['title'])}" for row in matched["findings"]]
        lines += [f"- Back in the report, expired on {entry['expires_on']}: {_cell(row['title'])}"
                  for row in matched["returned_findings"]]
        lines += [f"- {_cell(row['scanner'])} {_cell(row['rule_id'])}: "
                  f"{_cell(', '.join(row['files']) or row['observation_id'])}" for row in matched["leads"]]
        lines += [f"- Review club proposition {row['proposition_id']}: {_cell(', '.join(row['files']))}"
                  for row in matched["club_propositions"]]
    if record["returned_without_review"]:
        lines += ["", "## No longer covered, not reviewed", "",
                  "The review skipped these because an exception covered them. They need a new review.", ""]
        lines += [f"- {_cell(row.get('rule_id') or row.get('cwe'))}: "
                  f"{_cell(', '.join(row['files']) or row.get('observation_id') or row.get('proposition_id'))}"
                  for row in record["returned_without_review"]]
    return "\n".join(lines) + "\n"


def _marker(entry: RiskException) -> str:
    return f"[exception {entry.id} expired on {entry.expires_on}]"


def marked_title(title: str, entry: RiskException) -> str:
    suffix = f" {_marker(entry)}"
    return title[:MAX_TITLE - len(suffix)].rstrip() + suffix


def _ship_block(gate: Mapping[str, Any], packages: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    result = dict(gate["ship_block"])
    if isinstance(result.get("by_status"), Mapping):
        found = Counter(item["ship_block"]["status"] for item in packages)
        result["by_status"] = {key: found[key] for key in result["by_status"]}
    if isinstance(result.get("by_lane"), Mapping):
        lanes = Counter((item.get("lane"), item["ship_block"]["status"]) for item in packages)
        result["by_lane"] = {lane: {key: lanes[(lane, key)] for key in counts}
                             for lane, counts in result["by_lane"].items()}
    return result


def _filtered_gate(gate: Mapping[str, Any], hidden: frozenset[str],
                   marked: Mapping[str, RiskException]) -> dict[str, Any]:
    from appsec_review.jobs.job_final_publication_gate.classify import package_counts

    packages = []
    for item in gate["packages"]:
        if item["finding_package_id"] not in hidden:
            entry = marked.get(item["finding_package_id"])
            packages.append(item if entry is None else {**item, "title": marked_title(item["title"], entry)})
    claims, kept = ({item[key] for item in packages} for key in ("claim_id", "finding_package_id"))
    attachments = {}
    for name, rows in gate["attachments"].items():
        if name == "attack_chains":
            # A chain stays while one of its findings is still reported: it explains that finding.
            attachments[name] = [row for row in rows if not hidden & set(row["component_claim_ids"])
                                 or claims & set(row["component_claim_ids"])]
        else:
            attachments[name] = [row for row in rows if not hidden & {
                row.get("finding_package_id"), (row.get("finding") or {}).get("finding_package_id")}]
    return {**gate, "packages": packages, "attachments": attachments, "package_counts": package_counts(packages),
            "buckets": {name: [item for item in rows if item in kept] for name, rows in gate["buckets"].items()},
            "ship_block": _ship_block(gate, packages)}


def gate_view(run_root: Path, gate: Mapping[str, Any], policy: ExceptionPolicy | None, *,
              prior: Mapping[str, Any] | None = None) -> ExceptionView | None:
    """The accepted gate without the findings an active exception covers, and the record of what was covered.

    ``prior`` holds the rows already withheld from the review (``leads``, ``propositions`` and
    ``returned_without_review``). The accepted gate itself is never changed.
    """
    if policy is None:
        return None
    findings, returned, marked = [], [], {}
    if gate["packages"]:
        facts = _Findings(run_root, gate)
        try:
            for package in gate["packages"]:
                decision = policy.decide(facts.fact(package))
                row = {key: package.get(key) for key in ("finding_package_id", "claim_id", "title", "state", "bucket")}
                if decision.hidden:
                    findings.append({**row, "entry_ids": [entry.id for entry in decision.active]})
                elif decision.expired is not None:
                    returned.append({**row, "entry_ids": [decision.expired.id]})
                    marked[package["finding_package_id"]] = decision.expired
        finally:
            facts.close()
    record = build_record(gate["run_id"], policy, findings=findings, returned=returned, **(prior or {}))
    hidden = frozenset(row[key] for row in findings for key in ("finding_package_id", "claim_id"))
    view = _filtered_gate(gate, hidden, marked) if findings or returned else gate
    statement = _statement(record["summary"])
    if statement is not None:
        view = {**view, "limitations": [*view["limitations"], {
            "limitation_id": LIMITATION_ID, "kind": "notice", "statement": statement,
            "count": _hidden_count(record["summary"])}]}
    return ExceptionView(policy, view, record, hidden)


# --------------------------------------------------------------------------- what the run recorded

def rows_of(record: Mapping[str, Any], name: str) -> list[dict[str, Any]]:
    """Rows of one kind from a record, with the entries that matched each."""
    found: dict[str, dict[str, Any]] = {}
    for entry in record["entries"]:
        for row in entry["matched"][name]:
            found.setdefault(json.dumps(row, sort_keys=True), {**row, "entry_ids": []})["entry_ids"].append(entry["id"])
    return [found[key] for key in sorted(found)]


def prior_rows(record: Mapping[str, Any] | None) -> dict[str, list[dict[str, Any]]]:
    if record is None:
        return {}
    return {"leads": rows_of(record, "leads"), "propositions": rows_of(record, "club_propositions")}


def _current_outputs(run_root: Path, job_id: str) -> list[Path]:
    return sorted((Path(run_root) / "jobs" / job_id).glob("*/current/out"))


def review_record(run_root: Path) -> dict[str, Any] | None:
    """The record the accepted inference review published, or ``None`` when it had no list."""
    for output in _current_outputs(run_root, "job_inference_security_review"):
        path = output / "scores_and_findings" / RECORD_NAME
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    return None


def policy_for_run(run_root: Path) -> ExceptionPolicy | None:
    """The policy a reader outside a job applies: the accepted review's, else the frozen configuration's."""
    record = review_record(run_root)
    if record is not None:
        return ExceptionPolicy.from_view(record["policy"])
    if _current_outputs(run_root, "job_inference_security_review"):
        return None
    from appsec_review.config.risk_exceptions import parse_risk_exceptions
    from appsec_review.runtime.configuration import configuration_snapshot

    try:
        document = configuration_snapshot(Path(run_root)).document
    except (OSError, ValueError, KeyError):
        return None
    if "risk_exceptions" not in document:
        return None
    return policy_for(parse_risk_exceptions(document["risk_exceptions"], product=document.get("product")), run_root)


# ------------------------------------------------------------------------------------ the trackers

@dataclass(frozen=True)
class TrackerExceptions:
    """The exceptions as the tracker pages apply them: rows known to be hidden, then the matcher itself."""

    policy: ExceptionPolicy
    hidden: frozenset[str] = frozenset()         # finding package and claim ids
    observations: frozenset[str] = frozenset()   # scanner observation ids of hidden leads
    marked: Mapping[str, str] = field(default_factory=dict)

    @classmethod
    def of(cls, policy: ExceptionPolicy | None, record: Mapping[str, Any] | None = None) -> TrackerExceptions | None:
        if policy is None:
            return None
        if record is None or record["policy"] != policy.view():
            return cls(policy)
        keys = ("finding_package_id", "claim_id")
        entries = {entry.id: entry for entry in policy.exceptions.entries}
        return cls(policy, frozenset(row[key] for row in rows_of(record, "findings") for key in keys),
                   frozenset(row["observation_id"] for row in rows_of(record, "leads")),
                   {row[key]: _marker(entries[row["entry_ids"][0]])
                    for row in rows_of(record, "returned_findings") for key in keys})

    def decide(self, *, scanner: str | None = None, rule_ids: Iterable[Any] = (), cwes: Iterable[Any] = (),
               files: Iterable[Any] = (), observation_id: Any = None, identities: Iterable[Any] = ()
               ) -> tuple[bool, str | None]:
        """(hidden, expired marker) of one tracker row."""
        identities = [item for item in identities if isinstance(item, str)]
        if observation_id in self.observations or any(item in self.hidden for item in identities):
            return True, None
        marker = next((self.marked[item] for item in identities if item in self.marked), None)
        decision = self.policy.decide(Fact(
            tuple((scanner, rule_names(scanner, str(rule))) for rule in rule_ids) if scanner else (),
            frozenset(str(item) for item in cwes if item),
            tuple((_file(item),) for item in files if isinstance(item, str) and item)))
        return decision.hidden, _marker(decision.expired) if decision.expired is not None else marker


def _file(location: str) -> str:
    head, _, tail = location.rpartition(":")
    return head if head and tail.replace("-", "").isdigit() else location


__all__ = [
    "ACCEPTED_RISK", "Decision", "ExceptionPolicy", "ExceptionView", "Fact", "RECORD_MARKDOWN", "RECORD_NAME",
    "SCHEMA", "TrackerExceptions", "build_record", "entry_matches", "gate_view", "job_policy", "keep_propositions",
    "lead_rows", "marked_title", "partition_leads", "policy_for", "policy_for_run", "prior_rows", "render_record",
    "review_record", "rows_of", "rule_names", "run_date",
]
