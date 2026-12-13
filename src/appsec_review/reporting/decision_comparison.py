"""Descriptive comparisons of two independently graded, frozen operator exports."""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
import re
from typing import Any

from .benchmark_evidence import is_digest, require
from .decision_grades import CORRECT_OUTCOMES


_CONTROLS = ("protocol_sha256", "questions_sha256", "model_sha256", "permitted_evidence_sha256",
             "read_budget_sha256")
_COMMON = ("repository", "revision", "target_snapshot", "build_sha256", "answer_key_sha256",
           "answer_key_version", "policy", "scorer")
_CHANGES = ("gain", "loss", "changed_correct", "changed_other", "unchanged", "unpaired")
_RESOURCES = ("wall_seconds", "observed_dispatches", "failed_dispatches", "reported_tokens",
              "tokens_per_correct_disposition")


def validate_pairing(value: object, items: Sequence[Mapping[str, Any]]) -> None:
    """Validate an auditor's control declaration, not the underlying experimental design."""
    if not isinstance(value, Mapping) or set(value) != {*_CONTROLS, "arm", "independent", "held_out", "clusters"}:
        raise ValueError("invalid pairing declaration")
    require(value["arm"] in ("baseline", "candidate") and all(is_digest(value[k]) for k in _CONTROLS),
            "pairing requires a named arm and all control digests")
    require(value["held_out"] is True and value["independent"] is True,
            "pairing requires held-out questions and independent grading")
    clusters = value["clusters"]
    require(isinstance(clusters, Mapping) and set(clusters) == {row["id"] for row in items},
            "clusters must cover the exact keyed population")
    grouped: dict[str, str] = {}
    for row in items:
        cluster = clusters[row["id"]]
        require(isinstance(cluster, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", cluster) is not None,
                f"{row['id']}: expected a shared-answer cluster ID matching [A-Za-z0-9][A-Za-z0-9_.-]*")
        claim = row["claim_id"]
        if claim is not None:
            require(grouped.setdefault(claim, cluster) == cluster, "one linked claim split across answer clusters")


def _change(before: str, after: str) -> str:
    if "unlabelled" in (before, after):
        return "unpaired"
    if before == after:
        return "unchanged"
    if (before in CORRECT_OUTCOMES) != (after in CORRECT_OUTCOMES):
        return "gain" if after in CORRECT_OUTCOMES else "loss"
    return "changed_correct" if after in CORRECT_OUTCOMES else "changed_other"


def _counts(changes: Counter[str]) -> dict[str, int]:
    return {name: changes[name] for name in _CHANGES}


def _resources(before: Mapping[str, Any], after: Mapping[str, Any]) -> dict[str, Any]:
    comparison = {}
    for name in _RESOURCES:
        a, b = before[name], after[name]
        known = a is not None and b is not None
        if name in ("observed_dispatches", "failed_dispatches"):
            known = known and all(r["observed_receipts"] and not r["sequence_gaps"] for r in (before, after))
        comparison[name] = {"baseline": a, "candidate": b, "delta": round(b - a, 3) if known else None}
    return comparison


def compare_decisions(baseline: Mapping[str, Any], candidate: Mapping[str, Any]) -> dict[str, Any]:
    """Compare two internal summaries; never accept a precomputed score file as a run."""
    a, b = baseline["binding"], candidate["binding"]
    require(a["run_id"] != b["run_id"], "decision comparison requires two distinct runs")
    for name in _COMMON:
        require(a[name] == b[name], f"decision comparison: different {name}")
    arms: list[Mapping[str, Any]] = []
    for doc, arm in ((baseline, "baseline"), (candidate, "candidate")):
        pairing = doc.get("pairing")
        if not isinstance(pairing, Mapping) or pairing.get("arm") != arm:
            raise ValueError(f"decision comparison requires a {arm} pairing declaration")
        arms.append(pairing)
    for name in (*_CONTROLS, "clusters"):
        require(arms[0][name] == arms[1][name], f"decision comparison: different {name}")
    models = [doc["review_resources"]["served_models_sha256"] for doc in (baseline, candidate)]
    if None not in models:
        require(models[0] == models[1], "decision comparison: different observed served models")

    previous = {row["id"]: row for row in baseline["decisions"]["items"]}
    rows = []
    totals: Counter[str] = Counter()
    classes: dict[str, Counter[str]] = defaultdict(Counter)
    clusters: dict[str, Counter[str]] = defaultdict(Counter)
    paired_before: Counter[str] = Counter()
    paired_after: Counter[str] = Counter()
    retained: Counter[str] = Counter()
    for item in candidate["decisions"]["items"]:
        key, group = item["id"], item["class"]
        old = previous.pop(key, None)
        if old is None or old["class"] != group:
            raise ValueError("different keyed items or populations")
        before, after = old["outcome"], item["outcome"]
        change = _change(before, after)
        cluster = arms[0]["clusters"][key]
        totals[change] += 1
        classes[group][change] += 1
        clusters[cluster][change] += 1
        if change != "unpaired":
            paired_before[before] += 1
            paired_after[after] += 1
            if before == after:
                retained[before] += 1
        rows.append({
            "id": key, "class": group, "cluster": cluster, "change": change,
            "baseline": before, "candidate": after,
            "baseline_reference": old["reference"], "candidate_reference": item["reference"],
            "baseline_claim_id": old["claim_id"], "candidate_claim_id": item["claim_id"],
        })
    require(not previous, "different keyed items or populations")
    return {
        "basis": "operator_attested_controls",
        "baseline_binding": a, "baseline_labels_sha256": baseline["labels_sha256"],
        "same_review_configuration": a["review_configuration_sha256"] == b["review_configuration_sha256"],
        "observed_model_sets_match": None if None in models else True,
        "items": rows, "counts": _counts(totals), "paired": len(rows) - totals["unpaired"],
        "by_class": {k: _counts(v) for k, v in sorted(classes.items())},
        "clusters": {k: _counts(v) for k, v in sorted(clusters.items())},
        "paired_outcomes": {
            name: {"baseline": paired_before[name], "candidate": paired_after[name],
                   "entered": paired_after[name] - retained[name], "left": paired_before[name] - retained[name]}
            for name in sorted(candidate["decisions"]["counts"]) if name != "unlabelled"
        },
        "resources": _resources(baseline["review_resources"], candidate["review_resources"]),
        "baseline_reader_gaps": baseline["reader_gaps"],
        "baseline_review_resources": baseline["review_resources"],
        "baseline_correct_dispositions": baseline["correct_dispositions"],
        "baseline_outcomes": baseline["decisions"]["counts"],
        "baseline_hunt_scope": baseline["hunt_scope"],
        "baseline_publication_coverage": baseline["publication_coverage"],
        "baseline_requests": baseline["requests"],
        "baseline_traces": baseline["traces"],
    }


def comparison_markdown(result: Mapping[str, Any]) -> list[str]:
    lines = [
        "", "## Paired comparison", "",
        f"Baseline `{result['baseline_binding']['run_id']}`. {result['paired']} of {len(result['items'])} "
        f"items graded in both arms, across {len(result['clusters'])} declared clusters in the full population.",
        "Items sharing an answer are not independent trials. Conditions are operator attestations, "
        "not verified experimental controls. This comparison does not declare a winner.", "",
        "Review configuration hashes: " + ("same." if result["same_review_configuration"] else "different."),
        "Observed served model sets: " + ("same." if result["observed_model_sets_match"] else "unknown."), "",
        "| Population | Gains | Losses | Changed correct | Changed other | Unchanged | Unpaired |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for group, counts in [*result["by_class"].items(), ("All", result["counts"])]:
        lines.append(f"| {group} | " + " | ".join(str(counts[k]) for k in _CHANGES) + " |")
    lines.extend(["", "| Paired outcomes only | Baseline | Candidate | Entered | Left |",
                  "|---|---:|---:|---:|---:|"])
    for outcome, values in result["paired_outcomes"].items():
        lines.append(f"| {outcome} | {values['baseline']} | {values['candidate']} | "
                     f"{values['entered']} | {values['left']} |")
    lines.extend(["", "Whole attempts, not just the paired subset. A negative delta means less observed use.",
                  "", "| Resource | Baseline | Candidate | Delta |", "|---|---:|---:|---:|"])
    for resource, values in result["resources"].items():
        cells = [str(values[k]) if values[k] is not None else "unknown" for k in ("baseline", "candidate", "delta")]
        lines.append(f"| {resource} | " + " | ".join(cells) + " |")
    lines.extend(["", f"Baseline reader gaps: {len(result['baseline_reader_gaps'])}. "
                  "Check coverage and missing finals in both arms before interpreting resource changes."])
    return lines
