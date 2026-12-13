"""Operator-only audit of frozen smoke results. Never used in a review or publication decision."""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping
import json
from pathlib import Path
import re
from typing import Any

from appsec_review.inference.execution import RECEIPT_SCHEMA
from appsec_review.inference.usage import token_count
from appsec_review.jobs.artifacts import (
    CLAIM_LEDGER, FINAL_REPORT_PUBLICATIONS, HISTORY_DOCUMENTS, PROJECT_BUILD_DISPATCH, REVIEW_ACCEPTED_SCOPE,
)
from appsec_review.review.models import ClaimState
from appsec_review.review.team_contracts import HUNT_SCOPE_ACCOUNTING_SCHEMA, HuntScopeAccounting
from appsec_review.runtime.artifacts import Artifact, resolve_artifact_inputs, resolve_current_attempt
from appsec_review.storage import atomic_bytes, atomic_json, file_sha256
from appsec_review.storage.atomic import canonical_json_sha256
from appsec_review.storage.shared import safe_path

from . import smoke_score as smoke
from .benchmark_evidence import is_digest, repository, require, sha256
from .decision_comparison import compare_decisions, comparison_markdown, validate_pairing
from .decision_grades import CORRECT_OUTCOMES, grade_decisions, trace_summary
from .decision_receipts import receipt_summary

SCHEMA = "appsec-review/decision-quality/1"
LABEL_SCHEMA = "appsec-review/decision-labels/1"
TRACE_LABEL_SCHEMA = "appsec-review/decision-labels/2"
POLICY = "independent-disposition/1"


def _publication(run: smoke.RunData, artifact: Artifact, name: str, schema: str, *,
                 expected_hash: str | None = None) -> Mapping[str, Any]:
    files = [row for row in resolve_artifact_inputs(run.run_dir, artifact) if row.relative_path == name]
    require(len(files) == 1 and files[0].instance == "default", f"expected one accepted {name}")
    attempt = resolve_current_attempt(run.run_dir, artifact.job)
    if attempt is None:
        raise smoke.SmokeScoreError(f"{name}: no accepted instance")
    path = files[0].path.resolve(strict=True)
    require(path == attempt / "out" / artifact.name / name and (path.stat().st_mode & 0o222) == 0,
            f"{name}: not sealed in the accepted instance")
    status = run.read_json(attempt / "status.json", f"{artifact.job} status")
    require(isinstance(status, Mapping) and status.get("run_id") == run.run_id
            and status.get("job_id") == artifact.job and status.get("instance") == "default"
            and status.get("attempt_id") == attempt.name and status.get("terminal_status") != "NOT_APPLICABLE",
            f"{name}: invalid instance identity or status")
    value = run.read_json(path, name)
    if not isinstance(value, Mapping) or value.get("schema") != schema or value.get("run_id", run.run_id) != run.run_id:
        raise smoke.SmokeScoreError(f"{name}: unreadable or foreign publication")
    if expected_hash is not None:
        require(file_sha256(path) == expected_hash, f"{name}: file differs from accepted receipt")
    return value


def _inputs(run: smoke.RunData, key: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any], Mapping[str, Any]]:
    history = _publication(run, HISTORY_DOCUMENTS, "resolve_sources-bind_snapshot-binding.json",
                           "appsec-review/source-history-binding/1")
    source = history.get("source")
    repo, revision = repository(key.get("repository")), key.get("commit")
    require(history.get("binding") == "exact" and isinstance(source, Mapping)
            and type(source.get("source_count")) is int and source["source_count"] == 1 and source.get("root") == "."
            and repo is not None and repository(source.get("github_repository")) == repo
            and isinstance(revision, str) and bool(re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", revision))
            and history.get("snapshot_commit") == revision,
            "answer key does not match the exact repository and revision")
    history_view = _publication(run, HISTORY_DOCUMENTS, "analyze-rank-hotspots.json", "appsec-review/history-hotspots/2")
    build = _publication(run, PROJECT_BUILD_DISPATCH, "accepted-project-build-dispatch.json", PROJECT_BUILD_DISPATCH.schema)
    scope = _publication(run, REVIEW_ACCEPTED_SCOPE, "accepted-scope.json", REVIEW_ACCEPTED_SCOPE.schema)
    head = _publication(run, CLAIM_LEDGER, "ledger-head-receipt.json", "appsec-review/claim-ledger-head/1")
    require(is_digest(head.get("projection_file_sha256")), "ledger receipt missing projection hash")
    projection = _publication(run, CLAIM_LEDGER, "projection.json", "appsec-review/claim-projection/1",
                              expected_hash=head["projection_file_sha256"])
    report = _publication(run, FINAL_REPORT_PUBLICATIONS, "final-report.json", FINAL_REPORT_PUBLICATIONS.schema)
    snapshot = history_view.get("snapshot")
    target = scope.get("target_snapshot")
    require(isinstance(snapshot, Mapping) and snapshot.get("snapshot_commit") == revision and is_digest(target)
            and snapshot.get("target_snapshot") == build.get("source_fingerprint") == target,
            "history, build and review do not identify the same target")
    require(head.get("ledger_head_sha256") == projection.get("ledger_head_sha256"),
            "claim projection does not match the accepted ledger receipt")
    provenance = report.get("provenance")
    require(isinstance(provenance, Mapping) and scope.get("run_id") == report.get("run_id") == run.run_id
            and is_digest(provenance.get("configuration_sha256"))
            and is_digest(scope.get("manifest_sha256")) and is_digest(projection.get("ledger_head_sha256"))
            and provenance.get("accepted_manifest_sha256") == scope["manifest_sha256"]
            and provenance.get("ledger_head_sha256") == projection["ledger_head_sha256"],
            "final report does not bind the accepted review scope and ledger")
    review_attempt = run.attempt_dir(smoke.REVIEW_JOB)
    require(review_attempt is not None and projection == run.projection() and report == run.final_report(),
            "mechanical scorer and decision audit selected different publications")
    binding = {
        "run_id": run.run_id, "repository": repo, "revision": revision, "target_snapshot": target,
        "review_attempt_id": review_attempt.name,
        "build_sha256": canonical_json_sha256(build), "answer_key_sha256": sha256(smoke._canonical(key)),
        "answer_key_version": key.get("version"), "manifest_sha256": scope["manifest_sha256"],
        "scope_sha256": canonical_json_sha256(scope), "ledger_head_sha256": head["ledger_head_sha256"],
        "review_configuration_sha256": provenance["configuration_sha256"],
        "projection_sha256": head["projection_file_sha256"], "report_sha256": canonical_json_sha256(report),
        "policy": POLICY, "scorer": smoke.SCHEMA,
    }
    claims = _by_claim(projection.get("claims"), "projection")
    return binding, claims, report


def _by_claim(rows: Any, name: str) -> dict[str, Any]:
    if not isinstance(rows, list):
        raise smoke.SmokeScoreError(f"{name}: expected a list of decisions")
    result = {}
    for row in rows:
        cid = row.get("claim_id") if isinstance(row, Mapping) else None
        if not isinstance(cid, str) or not cid or cid in result:
            raise smoke.SmokeScoreError(f"{name}: missing or duplicate claim identity")
        result[cid] = row
    return result


def _packages(report: Mapping[str, Any], claims: Mapping[str, Any]) -> dict[str, Any]:
    packages: dict[str, Any] = {}
    package_ids: set[str] = set()
    for field, bucket, states in (
        ("findings", "publishable", ("confirmed",)),
        ("verification_backlog", "verification_backlog", ("supported",)),
        ("withheld", "withheld", ("supported", "confirmed")),
    ):
        for cid, row in _by_claim(report.get(field), field).items():
            package_id = row.get("finding_package_id")
            require(cid in claims and cid not in packages and row.get("bucket") == bucket
                    and row.get("state") in states and row["state"] == claims[cid].get("state")
                    and isinstance(package_id, str) and bool(package_id) and package_id not in package_ids,
                    f"{field}: inconsistent claim, package or disposition")
            package_ids.add(package_id)
            packages[cid] = row
    return packages


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate field in decision labels")
    return obj


def _labels(path: Path | None, binding: Mapping[str, Any]) -> tuple[dict[str, Any], str | None]:
    if path is None:
        return {"labels": []}, None
    with path.open("rb") as stream:
        data = stream.read(smoke.MAX_JSON_BYTES + 1)
    require(len(data) <= smoke.MAX_JSON_BYTES, f"decision labels exceed the {smoke.MAX_JSON_BYTES} byte read bound")
    labels = json.loads(data, object_pairs_hook=_unique_object)
    if not isinstance(labels, dict) or labels.get("schema") not in (LABEL_SCHEMA, TRACE_LABEL_SCHEMA):
        raise smoke.SmokeScoreError("expected decision-labels/1 or decision-labels/2")
    fields = {"schema", "binding", "labels"}
    if labels["schema"] == TRACE_LABEL_SCHEMA:
        fields.update(("traces", "pairing"))
        require(isinstance(labels.get("traces"), list), "decision-labels/2 requires a traces array")
    require(labels.keys() == fields, f"{labels['schema']} requires exactly {', '.join(sorted(fields))}")
    require(isinstance(labels["labels"], list), "decision labels must be an array")
    supplied = labels["binding"]
    require(isinstance(supplied, dict) and supplied.keys() == binding.keys(),
            "copy the full binding object from the unlabelled export for this exact run")
    for name, expected in binding.items():
        require(supplied[name] == expected, f"decision labels for this exact run must match binding.{name}")
    return labels, sha256(data)


def _resources(run: smoke.RunData, correct: int, complete: bool) -> dict[str, Any]:
    """Use only the accepted review attempt; concurrent call durations are not wall time."""
    attempt = run.attempt_dir(smoke.REVIEW_JOB)
    if attempt is None:
        raise smoke.SmokeScoreError("no accepted inference attempt")
    status = run.read_json(attempt / "status.json", "inference status")
    identity = {"job_id": smoke.REVIEW_JOB, "attempt_id": attempt.name}
    require(isinstance(status, Mapping) and status.get("run_id") == run.run_id
            and all(status.get(k) == v for k, v in identity.items()), "foreign inference status")
    scope = run.data / "inference-executions" / canonical_json_sha256(identity)
    calls = missing = failures = replays = undispatched = sequence_gaps = 0
    missing_model = 0
    models: set[tuple[str, str]] = set()
    tokens: int | None = None
    last_sequence: dict[str, int] = {}
    for path in sorted(scope.glob("*/*.json")):
        safe_path(run.run_dir, path.relative_to(run.run_dir).as_posix())
        receipt = run.read_json(path, "review execution receipt")
        if (not isinstance(receipt, Mapping) or receipt.get("schema") != RECEIPT_SCHEMA
                or receipt.get("run_id") != run.run_id or any(receipt.get(k) != v for k, v in identity.items())
                or path.parent.name != receipt.get("execution_id")
                or type(receipt.get("dispatched")) is not bool
                or receipt.get("status") not in ("SUCCEEDED", "TIMED_OUT", "CANCELLED", "FAILED")
                or type(receipt.get("sequence")) is not int or receipt["sequence"] < 1
                or path.name != f"{receipt['sequence']:06d}.json"):
            raise smoke.SmokeScoreError(f"invalid or foreign model receipt: {run.rel(path)}")
        if receipt["sequence"] != last_sequence.get(path.parent.name, 0) + 1:
            sequence_gaps += 1
        last_sequence[path.parent.name] = receipt["sequence"]
        usage = receipt.get("usage") if isinstance(receipt.get("usage"), Mapping) else {}
        if not receipt["dispatched"]:
            undispatched += 1
            continue
        if usage.get("source") == "replay":
            replays += 1
            continue
        calls += 1
        failures += int(receipt.get("status") != "SUCCEEDED")
        provider, model = receipt.get("served_provider"), receipt.get("served_model")
        if isinstance(provider, str) and provider.strip() and isinstance(model, str) and model.strip():
            models.add((provider, model))
        else:
            missing_model += 1
        if usage.get("source") != "provider":
            missing += 1
            continue
        incoming, outgoing = token_count(usage.get("input_tokens")), token_count(usage.get("output_tokens"))
        if incoming is None or outgoing is None or usage.get("unavailable_reason"):
            missing += 1
        if incoming is not None or outgoing is not None:
            tokens = (tokens or 0) + (incoming or 0) + (outgoing or 0)
    if not last_sequence:
        run.gap("review resources: no execution receipts for the accepted attempt")
    if sequence_gaps:
        run.gap("review resources: incomplete execution receipt sequences")
    elapsed = smoke._elapsed_seconds(status)
    if elapsed is None or elapsed < 0:
        run.gap("review resources: missing or inconsistent attempt timestamps")
        elapsed = None
    measured = tokens if calls and not missing and not sequence_gaps else None
    return {
        "attempt_id": attempt.name, "wall_seconds": round(elapsed, 3) if elapsed is not None else None,
        "observed_receipts": calls + undispatched + replays, "sequence_gaps": sequence_gaps,
        "undispatched": undispatched, "replays": replays,
        "observed_dispatches": calls, "failed_dispatches": failures, "incomplete_usage": missing,
        "missing_served_identity": missing_model,
        "served_models_sha256": canonical_json_sha256(sorted(models))
        if calls and not missing_model and not sequence_gaps else None,
        "observed_token_lower_bound": tokens, "reported_tokens": measured,
        "tokens_per_correct_disposition": round(measured / correct, 2)
        if measured is not None and correct and complete else None,
    }


def _origin(claim: Mapping[str, Any] | None) -> str:
    if claim is None:
        return "no_link"
    # A package can be rehomed. Its final lane is not proof of who submitted it.
    submissions = claim.get("origin_submissions")
    if not isinstance(submissions, list) or not all(
        isinstance(row, Mapping) and row.get("lane") in ("lead", "hunt") for row in submissions
    ):
        return "unknown"
    lanes = {row.get("lane") for row in submissions}
    if lanes == {"lead", "hunt"}:
        return "both"
    if lanes == {"lead"} or lanes == {"hunt"}:
        return next(iter(lanes))
    return "unknown"


def _hunt_scope(run: smoke.RunData) -> dict[str, Any]:
    doc = run.hunt_scope_accounting()
    if doc is None:
        return {
            "artifact_present": False, "reason": "hunt_scope_accounting_not_published", "cohort": "unknown",
            "scanner_blind": None, "configured_units_count": None, "assigned_units_count": None,
            "completed_units_count": None, "incomplete_units_count": None, "scope_complete": None,
        }
    sealed = _publication(run, CLAIM_LEDGER, "hunt-scope-accounting.json", HUNT_SCOPE_ACCOUNTING_SCHEMA)
    require(doc == sealed and type(doc.get("scanner_blind")) is bool and type(doc.get("scope_complete")) is bool
            and all(isinstance(doc.get(k), list) for k in ("configured_unit_keys", "assigned_unit_keys",
                                                           "completed_unit_keys", "incomplete_units")),
            "incomplete or inconsistent hunt scope publication")
    try:
        scope = HuntScopeAccounting.from_json(doc)
    except (KeyError, TypeError, ValueError) as exc:
        raise smoke.SmokeScoreError("invalid hunt scope accounting") from exc
    require(all(doc.get(name) == value for name, value in scope.to_json().items()),
            "inconsistent hunt scope accounting")
    return {
        "artifact_present": True, "reason": None, "cohort": scope.cohort.value, "scanner_blind": scope.scanner_blind,
        "configured_units_count": len(set(scope.configured_unit_keys)),
        "assigned_units_count": len(set(scope.assigned_unit_keys)),
        "completed_units_count": len(set(scope.completed_unit_keys)),
        "incomplete_units_count": len({unit for unit, _ in scope.incomplete_units}),
        "scope_complete": scope.scope_complete,
    }


def _summarize(run: smoke.RunData, key: Mapping[str, Any], label_path: Path | None) -> dict[str, Any]:
    binding, claims, report = _inputs(run, key)
    require(isinstance(key.get("version"), str) and bool(key["version"].strip()), "missing answer-key version")
    require(bool(key["planted"]) and all(isinstance(row, Mapping) and isinstance(row.get("id"), str)
            and row["id"].strip() and row.get("class") in smoke.PLANTED_CLASSES for row in key["planted"]),
            "expected a nonempty key with identified items from supported benchmark classes")
    packages = _packages(report, claims)
    published = {cid for cid, package in packages.items() if package["bucket"] == "publishable"}
    envelope, label_hash = _labels(label_path, binding)
    keyed = smoke.keyed_scoring(run, key, matches_only=True)
    grades = grade_decisions(keyed["items"], envelope["labels"], claim_ids=set(claims), published_claim_ids=published)
    traces = trace_summary(grades["items"], envelope["traces"]) if "traces" in envelope else None
    pairing = envelope.get("pairing")
    if pairing is not None:
        validate_pairing(pairing, grades["items"])
    matches = {row["id"]: row["claims"] for row in keyed["items"]}
    mechanical: dict[str, Counter[str]] = defaultdict(Counter)
    origins: dict[str, Counter[str]] = defaultdict(Counter)
    for item in grades["items"]:
        site_ids = {row["claim_id"] for row in matches[item["id"]]}
        if site_ids & published:
            bucket = "reported"
        elif any(packages.get(cid, {}).get("bucket") == "verification_backlog" for cid in site_ids):
            bucket = "backlog"
        else:
            bucket = "other_claim" if site_ids else "no_match"
        item["mechanical"] = bucket
        mechanical[item["class"]][bucket] += 1
        claim = claims.get(item["claim_id"])
        item["origin"] = _origin(claim)
        item["claim_state"] = claim.get("state") if claim is not None else None
        if claim is not None and item["outcome"] in ("grounded_negative", "unsupported_negative"):
            require(item["claim_state"] in (ClaimState.CONTRADICTED, ClaimState.NOT_REACHABLE,
                                            ClaimState.NOT_EXPLOITABLE_IN_OBSERVED_CONFIGURATION),
                    f"{item['id']}: linked claim has no explicit negative decision")
        package = packages.get(item["claim_id"])
        item["publication"] = None if package is None else {
            name: package.get(name) for name in ("bucket", "finding_package_id", "adjudication_id",
                                                 "verification_review_id", "independence", "missing_predicates",
                                                 "withheld_reasons")
        }
        origins[item["origin"]][item["outcome"]] += 1
    counts = grades["counts"]
    linked = {row["claim_id"] for row in grades["items"] if row["claim_id"] in published}
    correct = sum(counts[name] for name in CORRECT_OUTCOMES)
    resources = _resources(run, correct, not counts.get("unlabelled"))
    requests = receipt_summary(run)
    scope = _hunt_scope(run)
    return {
        "schema": SCHEMA, "binding": binding, "labels_sha256": label_hash,
        "traces": traces, "pairing": pairing,
        "mechanical": dict(mechanical), "decisions": grades, "correct_dispositions": correct,
        "publication_coverage": {"published_claims": len(published), "linked_claims": len(linked),
                                 "unlinked_claim_ids": sorted(published - linked)},
        "origins": dict(origins), "requests": requests, "review_resources": resources,
        "hunt_scope": scope,
        "reader_gaps": sorted(run.gaps),
    }


def _markdown(doc: Mapping[str, Any]) -> str:
    grades = doc["decisions"]
    counts = grades["counts"]
    resources = doc["review_resources"]
    coverage = doc["publication_coverage"]
    labelled = len(grades["items"]) - counts["unlabelled"]
    lines = [
        "# Decision quality", "",
        f"Run `{doc['binding']['run_id']}`. Policy `{POLICY}`. {len(grades['items'])} keyed items; "
        f"{counts['unlabelled']} unlabelled.",
        (f"{doc['correct_dispositions']} of {labelled} labelled items were independently graded correct."
         if labelled else "No independent grades supplied."),
        "Location and dependency matches are not semantic judgments. Silence is not a clearance.", "",
        f"Labels link {coverage['linked_claims']} of {coverage['published_claims']} distinct published claims. "
        "Unlinked findings are ungraded, not presumed false positives.", "",
        "## Mechanical matches", "", "| Population | Reported | Backlog only | Other claim | No match |",
        "|---|---:|---:|---:|---:|",
    ]
    for group, values in sorted(doc["mechanical"].items()):
        numbers = [str(values.get(k, 0)) for k in ("reported", "backlog", "other_claim", "no_match")]
        lines.append(f"| {group} | " + " | ".join(numbers) + " |")
    lines.extend(["", "## Independent dispositions", "",
                  "| Population | Grounded positive | Grounded negative | Justified abstention | "
                  "Unsupported positive | Unsupported negative | "
                  "Unresolved | Not assessed | Missing final | Unlabelled |",
                  "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"])
    for group, values in sorted(grades["by_class"].items()):
        if sum(values.values()):
            lines.append(f"| {group} | " + " | ".join(str(values[name]) for name in (
                "grounded_positive", "grounded_negative", "justified_abstention", "unsupported_positive",
                "unsupported_negative", "unresolved", "not_assessed", "missing_final", "unlabelled")) + " |")
    if doc["traces"] is not None:
        lines.extend(["", "## First documented break", "",
                      "One row per nonempty bucket. An earlier unknown prevents attribution. "
                      "A break is not necessarily an error; see the separate opportunity and publication judgments.",
                      "", "| Population | First break | Items |", "|---|---|---:|"])
        for group, buckets in sorted(doc["traces"]["counts"].items()):
            for name, total in buckets.items():
                if total:
                    lines.append(f"| {group} | {name} | {total} |")
    lines.extend(["", "## Linked claim origins", "", "| Outcome | Total | Hunt | Lead | Both | Unknown | No link |",
                  "|---|---:|---:|---:|---:|---:|---:|"])
    for name, total in sorted(counts.items()):
        cells = [str(doc["origins"].get(lane, {}).get(name, 0)) for lane in ("hunt", "lead", "both", "unknown", "no_link")]
        lines.append(f"| {name} | {total} | " + " | ".join(cells) + " |")
    hunt = doc["hunt_scope"]
    lines.extend(["", "Origins describe the linked claim, not assignment, exclusive credit or model independence.",
                  "", "## Hunt scope", ""])
    if hunt["artifact_present"]:
        for name in ("cohort", "scanner_blind", "configured_units_count", "assigned_units_count",
                     "completed_units_count", "incomplete_units_count", "scope_complete"):
            lines.append(f"- {name.replace('_', ' ')}: {hunt[name] if hunt[name] is not None else 'unknown'}")
    else:
        lines.append("No published scope accounting. Package association does not establish completed coverage.")
    lines.extend(["", "## Recorded evidence requests", ""])
    requests = doc["requests"]
    if requests["available"]:
        lines.extend(["Counts are by lane, not keyed item. Delivery alone does not settle a question.", "",
                      "| Lane | Requests | Obligations | Repeats | Outcomes |", "|---|---:|---:|---:|---|"])
        for lane, row in sorted(requests["lanes"].items()):
            fields = [str(row[k]) if row[k] is not None else "unknown"
                      for k in ("original_requests", "obligations", "coalesced_repeats")]
            outcomes = row["outcomes"]
            fields.append("unknown" if outcomes is None else
                          ", ".join(f"{k}: {v}" for k, v in outcomes.items()) or "none")
            lines.append(f"| {lane} | " + " | ".join(fields) + " |")
        lines.extend(["", "Transport states count distinct references, not verified contents.", "",
                      "| Lane | Obligations with refs | Without refs | Transport states |", "|---|---:|---:|---|"])
        for lane, row in sorted(requests["lanes"].items()):
            transport = row["transport"]
            if transport is None:
                lines.append(f"| {lane} | unknown | unknown | unknown |")
            else:
                states = ", ".join(f"{k}: {v}" for k, v in transport["states"].items()) or "none"
                lines.append(f"| {lane} | {transport['obligations_with_refs']} | "
                             f"{transport['obligations_without_refs']} | {states} |")
    else:
        lines.append("Request accounting unavailable. This is not a count of zero requests.")
    if requests["gaps"]:
        lines.append("")
        lines.extend(f"- {gap}" for gap in requests["gaps"])
    lines.extend(["", "## Accepted review attempt", "",
                  "Costs cover observed receipts only. Missing executions cannot be ruled out.", ""])
    for name, value in resources.items():
        lines.append(f"- {name.replace('_', ' ')}: {value if value is not None else 'unknown'}")
    if "comparison" in doc:
        lines.extend(comparison_markdown(doc["comparison"]))
    lines.extend(["", f"Reader gaps: {len(doc['reader_gaps'])}. See `decision-quality.json` for item links, "
                  "request accounting, coverage and immutable input identities.", ""])
    return "\n".join(lines)


def export_quality(run_dir: Path, key_path: Path, output: Path, labels: Path | None = None, *,
                   baseline: Path | None = None, baseline_labels: Path | None = None) -> None:
    require((baseline is None) == (baseline_labels is None) and (baseline is None or labels is not None),
            "a comparison requires a baseline directory and both label files")
    root = run_dir.resolve(strict=True)
    require(not output.is_symlink() and not output.exists(), "decision-quality output directory already exists")
    output = output.resolve()
    require(not output.is_relative_to(root), "decision-quality output must be outside the run")
    if baseline is not None:
        baseline = baseline.resolve(strict=True)
        require(not output.is_relative_to(baseline), "decision-quality output must be outside the baseline")
    key = smoke.load_answer_key(key_path)
    doc = _summarize(smoke.RunData(root), key, labels)
    if baseline is not None:
        before = _summarize(smoke.RunData(baseline), key, baseline_labels)
        doc["comparison"] = compare_decisions(before, doc)
    summary = _markdown(doc)
    output.mkdir(mode=0o700, parents=True)
    atomic_json(output / "decision-quality.json", doc)
    atomic_bytes(output / "decision-quality.md", summary.encode("utf-8"))
