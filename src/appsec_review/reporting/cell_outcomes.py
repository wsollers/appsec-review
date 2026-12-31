"""Per-role cell outcomes and model-call durations of an inference security review run (T-5028, step one).

Reads three run-owned sources and changes nothing but the optional output file:

* the sealed lane ledgers (``steps/<lane>/tasks/teams/ledger.jsonl``) for each cell's role, task, lane and
  package, from its ``cell_terminal`` record;
* every cell attempt receipt (``cells/<cell-id>/attempt-N.json``) for the attempt's status, the reason it
  ended, its turn, query and token counts and the retrieval tool errors its turns recorded;
* every model execution receipt (``data/inference-executions/*/*/*.json``) for wall time per model call by
  outcome and failure code;
* the hunting campaign plan artifact (``steps/packages/tasks/plan_hunt_campaign/hunt-plan.json``) for the
  ``hunt_planner`` role, which runs outside the lane ledgers (T-5030).

A cell whose lane has not sealed yet has no ledger record; its attempts are counted under the role
``unattributed`` so a partial run still reports honestly. Nothing here is evidence about the target: the
report describes where the run spent its cells.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from appsec_review.runtime.artifacts import completed_instances
from appsec_review.storage import run_folder

SCHEMA = "appsec-review/cell-outcomes/1"
REVIEW_JOB = "job_inference_security_review"
PACKAGE_ASSEMBLY_JOB = "job_review_package_assembly"
UNATTRIBUTED = "unattributed"


def _quantiles(values: Sequence[float]) -> dict[str, float]:
    if not values:
        return {"n": 0}
    ordered = sorted(values)
    pick = lambda q: ordered[min(len(ordered) - 1, int(len(ordered) * q))]  # noqa: E731
    return {"n": len(ordered), "p50": pick(0.5), "p90": pick(0.9), "max": ordered[-1],
            "sum": round(sum(ordered), 3)}


def _resolve_review_attempt(run_root: Path, attempt_id: str) -> tuple[Path, Path, str]:
    immutable_job = run_root / "jobs" / REVIEW_JOB
    if immutable_job.is_dir():
        for inst_dir in sorted(p for p in immutable_job.iterdir() if p.is_dir() and not p.is_symlink()):
            explicit = inst_dir / attempt_id
            if explicit.is_dir():
                return explicit, inst_dir, attempt_id
        completed = completed_instances(run_root, REVIEW_JOB)
        if completed:
            _, attempt_dir, _ = completed[-1]
            return attempt_dir, attempt_dir.parent, attempt_dir.name
        for inst_dir in sorted(p for p in immutable_job.iterdir() if p.is_dir() and not p.is_symlink()):
            attempts = sorted(p for p in inst_dir.glob("attempt_*") if p.is_dir() and not p.is_symlink())
            if attempts:
                return attempts[-1], inst_dir, attempts[-1].name
    job_root = run_root / "data" / "jobs" / REVIEW_JOB
    return job_root / "attempts" / attempt_id, job_root, attempt_id


def _ledger_cells(attempt_root: Path) -> dict[str, dict[str, Any]]:
    cells: dict[str, dict[str, Any]] = {}
    ledgers = sorted(attempt_root.glob("steps/*/tasks/teams/ledger.jsonl"))
    if not ledgers and attempt_root.is_dir():
        ledgers = sorted(attempt_root.glob("**/ledger.jsonl"))
    for ledger in ledgers:
        with ledger.open(encoding="utf-8") as stream:
            for line in stream:
                if not line.strip():
                    continue
                record = json.loads(line)
                body = record.get("body", record)
                if (record.get("kind") or body.get("kind")) != "cell_terminal":
                    continue
                cell = body["cell"]
                cells[cell["cell_id"]] = {"role": cell.get("role"), "task": cell.get("task"), "lane": cell.get("lane"),
                                          "package_id": cell.get("package_id"), "status": cell.get("status")}
    return cells


def _attempt_receipts(attempt_root: Path, job_root: Path):
    scoped = sorted((attempt_root / "cells").glob("*/attempt-*.json"))
    if not scoped and attempt_root.is_dir():
        scoped = sorted(attempt_root.glob("**/cells/*/attempt-*.json"))
    paths = scoped if scoped or (attempt_root / "cells").is_dir() else sorted(job_root.glob("cells/*/attempt-*.json"))
    for path in paths:
        yield json.loads(path.read_text(encoding="utf-8"))


def _planner(run_root: Path, attempt_root: Path) -> dict[str, Any] | None:
    """The hunting campaign planner's attempts (``hunt-plan.json``).

    The planner is one bounded tool-free turn (plus one repair turn) outside the lane ledgers, so it is reported
    under its own role from the plan artifact; a disabled planner reports nothing.
    """
    candidates: list[Path] = []
    direct = attempt_root / "steps" / "packages" / "tasks" / "plan_hunt_campaign" / "hunt-plan.json"
    if direct.is_file():
        candidates.append(direct)
    elif attempt_root.is_dir():
        candidates.extend(sorted(attempt_root.glob("**/hunt-plan.json")))
    if not candidates:
        for _, pkg_attempt, _ in completed_instances(run_root, PACKAGE_ASSEMBLY_JOB):
            candidates.extend(sorted(pkg_attempt.glob("**/hunt-plan.json")))
    if not candidates:
        return None
    document = json.loads(candidates[-1].read_text(encoding="utf-8"))
    if document.get("status") == "disabled":
        return None
    return document


def _execution_receipts(run_root: Path):
    seen: set[Path] = set()
    for path in sorted((run_root / "data" / "inference-executions").glob("*/*/*.json")):
        seen.add(path.resolve())
        yield json.loads(path.read_text(encoding="utf-8"))
    jobs_dir = run_root / "jobs"
    if jobs_dir.is_dir():
        for path in sorted(jobs_dir.glob("*/*/attempt_*/**/inference-executions/**/*.json")):
            resolved = path.resolve()
            if resolved not in seen:
                seen.add(resolved)
                yield json.loads(path.read_text(encoding="utf-8"))


def summarize(run_root: Path, attempt_id: str = "attempt_0001") -> dict[str, Any]:
    """Build the report document for ``run_root`` (``runs/<run-id>``)."""
    run_root = Path(run_root)
    attempt_root, job_root, resolved_attempt_id = _resolve_review_attempt(run_root, attempt_id)
    ledger = _ledger_cells(attempt_root)

    roles: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "attempts": 0, "cells": set(), "outcomes": Counter(), "reasons": Counter(), "output_tokens": 0,
        "turns": [], "queries": [], "retrieval_errors": Counter()})
    packages: dict[str, Counter] = defaultdict(Counter)
    for receipt in _attempt_receipts(attempt_root, job_root):
        cell_id = receipt["cell_id"]
        meta = ledger.get(cell_id)
        role = (meta or {}).get("role") or UNATTRIBUTED
        bucket = roles[role]
        bucket["attempts"] += 1
        bucket["cells"].add(cell_id)
        status = receipt.get("status") or "unknown"
        bucket["outcomes"][status] += 1
        if status != "succeeded":
            bucket["reasons"][receipt.get("reason") or receipt.get("gap_class") or status] += 1
        counts = receipt.get("counts") or {}
        bucket["output_tokens"] += int(counts.get("output_tokens") or 0)
        bucket["turns"].append(int(counts.get("turns") or len(receipt.get("turns") or [])))
        bucket["queries"].append(int(counts.get("queries") or 0))
        for turn in receipt.get("turns") or []:
            for retrieval in turn.get("retrievals") or []:
                if retrieval.get("status") == "tool_error":
                    bucket["retrieval_errors"][f"{retrieval.get('tool')}:{retrieval.get('error_class')}"] += 1
        if meta:
            packages[meta["package_id"]][status] += 1

    planner = _planner(run_root, attempt_root)
    hunt_plan: dict[str, Any] | None = None
    if planner is not None:
        bucket = roles["hunt_planner"]
        attempts = planner.get("attempts") or []
        bucket["attempts"] = 1
        bucket["cells"].add("hunt-planner")
        status = "succeeded" if planner.get("status") == "planned" else "failed"
        bucket["outcomes"][status] += 1
        if status != "succeeded":
            bucket["reasons"][planner.get("gap") or "fallback"] += 1
        bucket["output_tokens"] += sum(int((item.get("usage") or {}).get("output_tokens") or 0) for item in attempts)
        bucket["turns"].append(len(attempts))
        bucket["queries"].append(0)
        hunt_plan = {"plan_id": planner.get("plan_id"), "status": planner.get("status"), "gap": planner.get("gap"),
                     **{key: value for key, value in (planner.get("summary") or {}).items()}}

    executions: dict[str, list[float]] = defaultdict(list)
    failure_codes: Counter = Counter()
    models: Counter = Counter()
    for receipt in _execution_receipts(run_root):
        executions[receipt.get("status") or "unknown"].append(float(receipt.get("elapsed_ms") or 0) / 1000.0)
        if receipt.get("failure_code"):
            failure_codes[receipt["failure_code"]] += 1
        models[f"{receipt.get('served_provider')}/{receipt.get('served_model')}"] += 1

    def _role_document(bucket: dict[str, Any]) -> dict[str, Any]:
        return {"attempts": bucket["attempts"], "cells": len(bucket["cells"]),
                "outcomes": dict(sorted(bucket["outcomes"].items())),
                "reasons": dict(bucket["reasons"].most_common()),
                "output_tokens": bucket["output_tokens"],
                "turns": _quantiles(bucket["turns"]), "queries": _quantiles(bucket["queries"]),
                "retrieval_errors": dict(bucket["retrieval_errors"].most_common())}

    return {
        "schema": SCHEMA,
        "run_id": run_root.name,
        "attempt_id": resolved_attempt_id,
        "ledger_cells": len(ledger),
        "roles": {role: _role_document(bucket) for role, bucket in sorted(roles.items())},
        "hunt_plan": hunt_plan,
        "packages": {"count": len(packages),
                     "attempts_per_package": _quantiles([sum(c.values()) for c in packages.values()]),
                     "succeeded_per_package": _quantiles([c.get("succeeded", 0) for c in packages.values()]),
                     "without_success": sum(1 for c in packages.values() if not c.get("succeeded"))},
        "model_calls": {"by_status": {status: _quantiles(values) for status, values in sorted(executions.items())},
                        "failure_codes": dict(failure_codes.most_common()),
                        "served": dict(models.most_common())},
    }


def render(document: Mapping[str, Any]) -> str:
    lines = [f"cell outcomes for {document['run_id']} ({document['attempt_id']}); ledger cells {document['ledger_cells']}"]
    for role, info in document["roles"].items():
        outcomes = ", ".join(f"{k} {v}" for k, v in info["outcomes"].items())
        lines.append(f"  {role}: {info['attempts']} attempts over {info['cells']} cells; {outcomes}; "
                     f"output tokens {info['output_tokens']}; turns p50 {info['turns'].get('p50', 0)} "
                     f"p90 {info['turns'].get('p90', 0)}")
        for reason, count in list(info["reasons"].items())[:6]:
            lines.append(f"      {count:5d} {reason}")
        for error, count in list(info["retrieval_errors"].items())[:4]:
            lines.append(f"      {count:5d} retrieval tool_error {error}")
    plan = document.get("hunt_plan")
    if plan:
        lines.append(f"  hunt plan {plan.get('plan_id') or '-'}: {plan['status']}; areas {plan.get('areas', 0)} "
                     f"(reached {plan.get('reached', 0)}, not reached {plan.get('not_reached', 0)}); agents {plan.get('agents', 0)}; "
                     f"unassigned {plan.get('unassigned', 0)}" + (f"; gap {plan['gap']}" if plan.get('gap') else ''))
    pk = document["packages"]
    lines.append(f"  packages {pk['count']}; attempts per package p50 {pk['attempts_per_package'].get('p50', 0)} "
                 f"max {pk['attempts_per_package'].get('max', 0)}; packages without a succeeded cell {pk['without_success']}")
    for status, q in document["model_calls"]["by_status"].items():
        lines.append(f"  model calls {status}: n {q['n']} p50 {q.get('p50', 0):.0f}s p90 {q.get('p90', 0):.0f}s "
                     f"max {q.get('max', 0):.0f}s total {q.get('sum', 0) / 3600:.1f}h")
    if document["model_calls"]["failure_codes"]:
        lines.append("  failure codes: " + ", ".join(f"{k} {v}" for k, v in document["model_calls"]["failure_codes"].items()))
    lines.append("  served: " + ", ".join(f"{k} {v}" for k, v in document["model_calls"]["served"].items()))
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="cell-outcomes", description=__doc__.splitlines()[0])
    parser.add_argument("--run", required=True, type=run_folder, help="run directory, e.g. runs/2026-11-15-0005")
    parser.add_argument("--attempt", default="attempt_0001")
    parser.add_argument("--write", action="store_true",
                        help="also write data/verification/cell-outcomes.json and .txt under the run")
    args = parser.parse_args(argv)
    run_root = args.run
    if not ((run_root / "jobs" / REVIEW_JOB).is_dir() or (run_root / "data" / "jobs" / REVIEW_JOB).is_dir()):
        parser.error(f"{run_root} has no {REVIEW_JOB} data")
    document = summarize(run_root, args.attempt)
    text = render(document)
    if args.write:
        out = run_root / "data" / "verification"
        out.mkdir(parents=True, exist_ok=True)
        (out / "cell-outcomes.json").write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (out / "cell-outcomes.txt").write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0
