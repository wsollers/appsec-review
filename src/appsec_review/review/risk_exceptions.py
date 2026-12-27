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
from dataclasses import dataclass, field, replace
import datetime
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from appsec_review.config.risk_exceptions import RiskException, RiskExceptions, parse_date
from appsec_review.path_globs import matches as glob_matches
from appsec_review.review.lead_families import ACCEPTED_RISK, ARTIFACT_KINDS, ExcludedLead, Lead
from appsec_review.review.lead_triage_rules import match_binary_hardening_rule
from appsec_review.review.models import IntegrityError
from appsec_review.review.scope import PRODUCERS

if TYPE_CHECKING:
    from appsec_review.review.scope import AcceptedScope

SCHEMA = "appsec-review/risk-exceptions/1"
RECORD_NAME = "risk-exceptions.json"
RECORD_MARKDOWN = "risk-exceptions.md"
LIMITATION_ID = "risk_exceptions_active"
NOT_REVIEWED_ID = "risk_exceptions_not_reviewed"
# Tracker default: read what the run recorded, rather than being told by the running job.
FROM_RUN: Any = object()
MAX_TITLE = 200
MAX_ROW_LOCATIONS = 4          # locations a tracker row keeps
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
    return policy_for(getattr(getattr(unit.job, "config", None), "risk_exceptions", None), unit.job.run_root)


# --------------------------------------------------------------------------------------- the leads

def _artifact_names(entity: Mapping[str, Any]) -> tuple[str, ...]:
    payload = entity.get("payload")
    payload = payload if isinstance(payload, Mapping) else {}
    names = [entity.get("name"), payload.get("path"), payload.get("artifact_path")]
    return tuple(dict.fromkeys(name for name in names if isinstance(name, str) and name))


def _artifact_ids(identities: Iterable[Any]) -> list[str]:
    """The identities that name a built file (an evidence artifact is a tool's own output)."""
    from appsec_review.retrieval.router import identity_kind
    return sorted({item for item in identities
                   if isinstance(item, str) and identity_kind(item) in ARTIFACT_KINDS - {"evidence_artifact"}})


def _lead_facts(scope: AcceptedScope) -> Callable[[Lead], Fact]:
    known: dict[str, tuple[str, ...]] = {}

    def artifacts() -> dict[str, tuple[str, ...]]:
        if not known:
            shards = scope.select(lambda shard: shard["name"] in {"artifacts", "build", "build_security"}
                                  or PRODUCERS["artifact_scanner"](shard))
            for row in scope.store.entities(shards, kinds=tuple(sorted(ARTIFACT_KINDS))):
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
                         "files": sorted({names for names in known.subject_names() if names}),
                         "cwes": sorted(known.cwes), "severity": lead.reported_severity, "message": lead.message,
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
        files = {(str(path),) for path in (area_by_id.get(str(item.area_id)) or {}).get("source_paths") or ()}
        cwes = [item.cwe_id] if item.cwe_id else []
        decision = policy.decide(Fact(cwes=frozenset(cwes), subjects=tuple(sorted(files))))
        if decision.hidden:
            rows.append({"proposition_id": str(item.proposition_id), "cwes": cwes, "files": sorted(files),
                         "entry_ids": [entry.id for entry in decision.active]})
        else:
            kept.append(item)
    return kept, rows


# ----------------------------------------------------------------------------------- the findings

def _alert_accounting(run_root: Path, gate: Mapping[str, Any]) -> Mapping[str, Any]:
    """The accepted review's scanner alert accounting, empty when the review published none."""
    from appsec_review.jobs.bound_artifacts import read_bound_json

    reference = (gate.get("inputs") or {}).get("review_handoff")
    if not reference:
        return {}
    review = read_bound_json(run_root, reference)
    if not isinstance(review.get("sast_alert_accounting"), Mapping):
        output = ((review.get("outputs") or {}).get("publication.publish_handoff") or {}).get("artifact")
        review = read_bound_json(run_root, output) if isinstance(output, Mapping) else {}
    accounting = review.get("sast_alert_accounting")
    return read_bound_json(run_root, accounting) if isinstance(accounting, Mapping) else {}


class _Findings:
    """Facts of the gate's packages, resolving locations only for the packages an entry could match."""

    def __init__(self, run_root: Path, gate: Mapping[str, Any]) -> None:
        from appsec_review.jobs.job_final_report_publication.job import bind_gate_render_context

        self.run_root = Path(run_root).resolve()
        self.claims, _ = bind_gate_render_context(
            self.run_root, gate, {"findings": gate["packages"], "verification_backlog": []})
        self.accounting = _alert_accounting(self.run_root, gate)
        self.alerts: dict[str, list[Mapping[str, Any]]] = {}
        for row in self.accounting.get("alerts") or ():
            for claim_id in row.get("claim_ids") or ():
                self.alerts.setdefault(claim_id, []).append(row)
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

    def observations(self, package: Mapping[str, Any]) -> list[str]:
        """The alerts that led to this finding and to no other."""
        return sorted({str(row["observation_id"]) for row in self.alerts.get(package["claim_id"], ())
                       if set(row["claim_ids"]) == {package["claim_id"]}})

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
                "security_predicate": claim.get("security_predicate"),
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
    def trackers(self) -> TrackerExceptions | None:
        return TrackerExceptions.of(self.policy, self.record)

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


def _statement(summary: Mapping[str, int]) -> str | None:
    count, entries = summary["hidden_total"], summary["entries_hiding"]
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
    # An alert that led to a hidden finding is that finding, not a second one.
    behind = {item for row in findings for item in row["observation_ids"]}
    alerts = sum(row["observation_id"] not in behind for row in leads)
    return {
        "schema": SCHEMA, "run_id": run_id, "disposition": ACCEPTED_RISK,
        "notice": "These items are known and accepted until the date shown. They are not confirmed safe.",
        "policy": policy.view(),
        "summary": {"entries": len(entries), "active": statuses["active"], "expired": statuses["expired"],
                    "other_product": statuses["other_product"],
                    "unused": sum(entry["unused"] for entry in entries), "entries_hiding": len(hiding),
                    "hidden_total": len(findings) + alerts + len(propositions),
                    "hidden_findings": len(findings), "hidden_leads": len(leads),
                    "hidden_club_propositions": len(propositions), "returned_findings": len(returned)},
        "entries": entries,
        "returned_without_review": list(returned_without_review),
    }


def _cell(value: Any) -> str:
    return " ".join(str("" if value is None else value).replace("|", "\\|").split())


def _files(row: Mapping[str, Any]) -> str:
    return ", ".join(names[0] for names in row["files"])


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
                  f"{_cell(_files(row) or row['observation_id'])}" for row in matched["leads"]]
        lines += [f"- Review club proposition {row['proposition_id']}: {_cell(_files(row))}"
                  for row in matched["club_propositions"]]
    if record["returned_without_review"]:
        lines += ["", "## No longer covered, not reviewed", "",
                  "The review skipped these because an exception covered them. They need a new review.", ""]
        lines += [f"- {_cell(row.get('rule_id') or ', '.join(row['cwes']))}: "
                  f"{_cell(_files(row) or row.get('observation_id') or row.get('proposition_id'))}"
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


def _visible_patterns(accounting: Mapping[str, Any], record: Mapping[str, Any],
                      hidden: frozenset[str]) -> list[dict[str, Any]]:
    """The repeated-pattern groups without the sites and claims an exception covers."""
    observations = {row["observation_id"] for row in rows_of(record, "leads")}
    sites = Counter(row["canonical_observation_id"] for row in accounting.get("alerts") or ()
                    if row["observation_id"] in observations and row.get("canonical_observation_id")
                    and row["disposition"] == "incomplete:repeated_pattern")
    groups = []
    for group in accounting.get("repeated_patterns") or ():
        further = group["further_sites"] - sites[group["admitted_representatives"][0]]
        if further > 0:
            groups.append({**group, "further_sites": further, "same_pattern_claim_ids": [
                item for item in group["same_pattern_claim_ids"] if item not in hidden]})
    return groups


def _visible_limitations(gate: Mapping[str, Any], packages: Sequence[Mapping[str, Any]],
                         patterns: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """The gate's limitations, with those that count findings or repeated sites counting only the visible ones."""
    from appsec_review.jobs.job_final_publication_gate.classify import (
        package_limitations, repeated_pattern_limitations,
    )

    def counted(found: Sequence[Mapping[str, Any]], groups: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        warning = (gate.get("verification") or {}).get("warning")
        return {item["limitation_id"]: item
                for item in (*package_limitations(found, warning), *repeated_pattern_limitations(groups))}

    replaced, shown = {*counted(gate["packages"], ()), "repeated_patterns"}, counted(packages, patterns)
    return [shown.get(item["limitation_id"], item) for item in gate["limitations"]
            if item["limitation_id"] not in replaced or item["limitation_id"] in shown]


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
    ``returned_without_review``), by default as the accepted review recorded them. The accepted gate itself is
    never changed.
    """
    if policy is None:
        return None
    if prior is None:
        prior = prior_rows(gate_review_record(run_root, gate), policy)
    findings, returned, marked, accounting = [], [], {}, None
    if gate["packages"]:
        facts = _Findings(run_root, gate)
        accounting = facts.accounting
        try:
            for package in gate["packages"]:
                decision = policy.decide(facts.fact(package))
                row = {key: package.get(key) for key in ("finding_package_id", "claim_id", "title", "state", "bucket")}
                if decision.hidden:
                    findings.append({**row, "observation_ids": facts.observations(package),
                                     "entry_ids": [entry.id for entry in decision.active]})
                elif decision.expired is not None:
                    returned.append({**row, "observation_ids": facts.observations(package),
                                     "entry_ids": [decision.expired.id]})
                    marked[package["finding_package_id"]] = decision.expired
        finally:
            facts.close()
    record = build_record(gate["run_id"], policy, findings=findings, returned=returned, **prior)
    hidden = frozenset(row[key] for row in findings for key in ("finding_package_id", "claim_id"))
    view = _filtered_gate(gate, hidden, marked) if findings or returned else gate
    if findings or prior.get("leads"):
        accounting = _alert_accounting(run_root, gate) if accounting is None else accounting
        view = {**view, "limitations": _visible_limitations(
            gate, view["packages"], _visible_patterns(accounting, record, hidden))}
    notes = []
    statement = _statement(record["summary"])
    if statement is not None:
        notes.append({"limitation_id": LIMITATION_ID, "kind": "notice", "statement": statement,
                      "count": record["summary"]["hidden_total"]})
    skipped = len(record["returned_without_review"])
    if skipped:
        notes.append({"limitation_id": NOT_REVIEWED_ID, "kind": "gap", "count": skipped, "statement": (
            f"{skipped} item{'s' if skipped != 1 else ''} no longer covered by an exception "
            f"{'were' if skipped != 1 else 'was'} never reviewed; run a new review. See {RECORD_NAME}.")})
    if notes:
        view = {**view, "limitations": [*view["limitations"], *notes]}
    return ExceptionView(policy, view, record, hidden)


def shown_gate(unit: Any, gate: Mapping[str, Any]) -> tuple[Mapping[str, Any], ExceptionView | None]:
    """The gate a report job works from, with the view that produced it when the host lists accepted risks."""
    view = gate_view(unit.job.run_root, gate, job_policy(unit))
    return (gate, None) if view is None else (view.gate, view)


def pruned(view: ExceptionView | None, document: Any) -> Any:
    return document if view is None else view.prune(document)


def pruned_lean(view: ExceptionView | None, lean: Any) -> Any:
    """The formal-verification view without the results of hidden findings."""
    if view is None or not view.hidden:
        return lean
    return replace(
        lean, items=tuple(item for item in lean.items
                          if not {item.claim_id, item.finding_package_id} & view.hidden),
        verification_summary=view.prune(lean.verification_summary),
        **{name: {key: value for key, value in getattr(lean, name).items() if key not in view.hidden} for name in (
            "by_finding_package_id", "by_claim_id", "results_by_finding_package_id", "results_by_claim_id",
            "witnesses_by_finding_package_id", "witnesses_by_claim_id")})


def shown_chains(view: ExceptionView | None, items: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """The attack chain manifest rows whose chain the reports still show."""
    if view is None:
        return list(items)
    kept = {row["chain_id"] for row in view.gate["attachments"]["attack_chains"]}
    return [row for row in items if row["chain_id"] in kept]


def write_record(directory: Path, record: Mapping[str, Any]) -> tuple[Path, Path]:
    """Write the record and its readable view, and return both paths."""
    from appsec_review.storage import atomic_bytes, atomic_json

    paths = Path(directory) / RECORD_NAME, Path(directory) / RECORD_MARKDOWN
    atomic_json(paths[0], record)
    atomic_bytes(paths[1], render_record(record).encode("utf-8"))
    return paths


# --------------------------------------------------------------------------- what the run recorded

def rows_of(record: Mapping[str, Any], name: str) -> list[dict[str, Any]]:
    """Rows of one kind from a record, with the entries that matched each."""
    found: dict[str, dict[str, Any]] = {}
    for entry in record["entries"]:
        for row in entry["matched"][name]:
            found.setdefault(json.dumps(row, sort_keys=True), {**row, "entry_ids": []})["entry_ids"].append(entry["id"])
    return [found[key] for key in sorted(found)]


def gate_review_record(run_root: Path, gate: Mapping[str, Any]) -> dict[str, Any] | None:
    """The record of exactly the review attempt the gate accepted."""
    reference = (gate.get("inputs") or {}).get("review_handoff") or {}
    parts = Path(str(reference.get("path") or "")).parts
    path = Path(run_root).joinpath(*parts[:4], "out", "scores_and_findings", RECORD_NAME)
    if parts[:1] != ("jobs",) or not path.is_file():
        return None
    record = json.loads(path.read_text(encoding="utf-8"))
    if record.get("schema") != SCHEMA or record.get("run_id") != gate["run_id"]:
        raise IntegrityError("the review's risk exceptions record belongs to another run")
    return record


def prior_rows(record: Mapping[str, Any] | None, policy: ExceptionPolicy) -> dict[str, list[dict[str, Any]]]:
    """What the review already set aside, judged again when ``policy`` is not the one the review used."""
    if record is None:
        return {}
    leads, propositions = rows_of(record, "leads"), rows_of(record, "club_propositions")
    if record["policy"] == policy.view():
        return {"leads": leads, "propositions": propositions}
    kept: dict[str, list[dict[str, Any]]] = {"leads": [], "propositions": [], "returned_without_review": []}
    for name, rows in (("leads", leads), ("propositions", propositions)):
        for row in rows:
            decision = policy.decide(Fact(
                ((row["scanner"], rule_names(row["scanner"], row["rule_id"])),) if name == "leads" else (),
                frozenset(row["cwes"]), tuple(map(tuple, row["files"]))))
            if decision.hidden:
                kept[name].append({**row, "entry_ids": [entry.id for entry in decision.active]})
            else:
                kept["returned_without_review"].append(
                    {key: value for key, value in row.items() if key != "entry_ids"})
    return kept


def _current_outputs(run_root: Path, job_id: str) -> list[Path]:
    return sorted((Path(run_root) / "jobs" / job_id).glob("*/current/out"))


def _record(run_root: Path, job_id: str, artifact: str) -> dict[str, Any] | None:
    for output in _current_outputs(run_root, job_id):
        path = output / artifact / RECORD_NAME
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    return None


def review_record(run_root: Path) -> dict[str, Any] | None:
    """The record the accepted inference review published, or ``None`` when it had no list."""
    return _record(run_root, "job_inference_security_review", "scores_and_findings")


def report_record(run_root: Path) -> dict[str, Any] | None:
    """The record beside the published final report, or ``None`` when it had no list."""
    return _record(run_root, "job_final_report_publication", "final_report_publications")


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
    """The exceptions as the tracker pages apply them.

    A page hides exactly what the run recorded as hidden. Only before the review has recorded its decision
    (a live page of a running review) does the matcher decide from what the row itself says.
    """

    policy: ExceptionPolicy
    hidden: frozenset[str] = frozenset()         # finding package, claim and proposition ids
    observations: frozenset[str] = frozenset()   # scanner observation ids
    marked: Mapping[str, str] = field(default_factory=dict)
    leads_decided: bool = False
    findings_decided: bool = False

    @classmethod
    def of(cls, policy: ExceptionPolicy | None, record: Mapping[str, Any] | None = None, *,
           findings_decided: bool = True) -> TrackerExceptions | None:
        """What ``record`` lists as hidden; the bare matcher when it was made under another list."""
        if policy is None:
            return None
        if record is None or record["policy"] != policy.view():
            return cls(policy)
        findings, returned = rows_of(record, "findings"), rows_of(record, "returned_findings")
        entries = {entry.id: entry for entry in policy.exceptions.entries}
        return cls(
            policy,
            frozenset([*(row[key] for row in findings for key in ("finding_package_id", "claim_id")),
                       *(row["proposition_id"] for row in rows_of(record, "club_propositions"))]),
            frozenset([*(row["observation_id"] for row in rows_of(record, "leads")),
                       *(item for row in findings for item in row["observation_ids"])]),
            {identity: _marker(entries[row["entry_ids"][0]]) for row in returned
             for identity in (row["finding_package_id"], row["claim_id"], *row["observation_ids"])},
            leads_decided=True, findings_decided=findings_decided)

    @classmethod
    def for_run(cls, run_root: Path) -> TrackerExceptions | None:
        """For a reader outside a job: what the run itself recorded last."""
        policy = policy_for_run(run_root)
        if policy is None:
            return None
        report = report_record(run_root)
        if report is not None and report["policy"] == policy.view():
            return cls.of(policy, report)
        return cls.of(policy, review_record(run_root), findings_decided=False)

    @classmethod
    def during_review(cls, policy: ExceptionPolicy | None,
                      excluded_leads: Mapping[str, Any] | None) -> TrackerExceptions | None:
        """For the running review: the leads it has already set aside (``excluded-leads.json``)."""
        if policy is None or excluded_leads is None:
            return None if policy is None else cls(policy)
        return cls(policy, observations=frozenset(
            str(row["lead_id"]) for row in excluded_leads.get("leads") or () if row.get("exclusion") == ACCEPTED_RISK),
            leads_decided=True)


def review_exceptions_record(unit: Any, scope: AcceptedScope, collection: Any) -> dict[str, Any] | None:
    """The record the inference review publishes: what it did not give to a model."""
    from appsec_review.jobs.bound_artifacts import read_bound_json

    policy = job_policy(unit)
    if policy is None:
        return None
    club = unit.outputs.get("club_verification.verify_propositions") or {}
    preverified = read_bound_json(unit.job.run_root, club["preverified"]) if club.get("preverified") else {}
    return build_record(unit.job.run_id, policy, leads=lead_rows(scope, collection.excluded, policy),
                        propositions=preverified.get("accepted_risk_propositions", ()))


def review_tracker_exceptions(unit: Any) -> TrackerExceptions | None:
    """What the tracker pages of the running inference review apply."""
    from appsec_review.jobs.bound_artifacts import read_bound_json

    policy = job_policy(unit)
    if policy is None:
        return None
    reference = (getattr(unit, "outputs", {}).get("packages.assemble_lead_packages") or {}).get("excluded_leads")
    return TrackerExceptions.during_review(
        policy, read_bound_json(unit.job.run_root, reference) if reference else None)


def keep_hits(exceptions: TrackerExceptions | None, hits: Sequence[Any]) -> list[Any]:
    """Scanner alerts a tracker page may show; an alert whose exception expired says so."""
    if exceptions is None:
        return list(hits)
    kept = []
    for hit in hits:
        decision = exceptions.policy.decide(Fact(
            ((hit.scanner, rule_names(hit.scanner, hit.rule_id)),), frozenset({hit.cwe_id} if hit.cwe_id else ()),
            ((hit.path,),) if hit.path else ()))
        if hit.observation_id in exceptions.observations or (decision.hidden and not exceptions.leads_decided):
            continue
        marker = exceptions.marked.get(hit.observation_id) or (decision.expired and _marker(decision.expired))
        kept.append(replace(hit, message=f"{hit.message} {marker}") if marker else hit)
    return kept


def keep_dependencies(exceptions: TrackerExceptions | None, rows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Vulnerable dependencies a tracker page may show: hidden once every alert behind one is hidden."""
    if exceptions is None:
        return list(rows)
    kept = []
    for row in rows:
        ids = set(row["observation_ids"])
        decision = exceptions.policy.decide(Fact(
            (("", frozenset(row["rule_ids"])),), frozenset({row["cwe_id"]} if row["cwe_id"] else ()),
            ((row["path"],),) if row["path"] else ()))
        if ids <= exceptions.observations if ids and exceptions.leads_decided else decision.hidden:
            continue
        kept.append({**row, "message": f"{row['message']} {_marker(decision.expired)}"} if decision.expired else row)
    return kept


def keep_rows(exceptions: TrackerExceptions | None, rows: Sequence[dict[str, Any]], text: str) -> list[dict[str, Any]]:
    """Claims and propositions a tracker page may show; ``text`` names the column that carries the marker."""
    if exceptions is None:
        return list(rows)
    kept = []
    for row in rows:
        identities = [row.get(key) for key in ("finding_package_id", "claim_id", "proposition_id")]
        if any(item in exceptions.hidden for item in identities if item):
            continue
        marker = next((exceptions.marked[item] for item in identities if item in exceptions.marked), None)
        if not exceptions.findings_decided:
            files = tuple((_file(str(item)),) for item in row.get("affected_locations") or ())
            decision = exceptions.policy.decide(Fact(
                cwes=frozenset({row["cwe_id"]} if row.get("cwe_id") else ()),
                # The row keeps only the first locations, so a full list may leave some out.
                subjects=files if len(files) < MAX_ROW_LOCATIONS else ()))
            if decision.hidden:
                continue
            marker = marker or (decision.expired and _marker(decision.expired))
        kept.append({**row, text: f"{row[text]} {marker}"} if marker else row)
    return kept


def _file(location: str) -> str:
    head, _, tail = location.rpartition(":")
    return head if head and tail.replace("-", "").isdigit() else location


__all__ = [
    "ACCEPTED_RISK", "Decision", "ExceptionPolicy", "ExceptionView", "FROM_RUN", "Fact", "RECORD_MARKDOWN",
    "RECORD_NAME", "SCHEMA", "TrackerExceptions", "build_record", "entry_matches", "gate_review_record", "gate_view",
    "job_policy", "keep_dependencies", "keep_hits", "keep_propositions", "keep_rows", "lead_rows", "marked_title",
    "partition_leads", "policy_for", "policy_for_run", "prior_rows", "pruned", "pruned_lean", "render_record",
    "report_record", "review_exceptions_record", "review_record", "review_tracker_exceptions", "rows_of", "rule_names",
    "run_date", "shown_chains", "shown_gate", "write_record",
]
