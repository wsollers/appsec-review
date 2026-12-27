#!/usr/bin/env python3
"""Work an attack-chain queue of any length through the real stage, with a stub in place of the model.

    python scripts/attack-chain-load.py --findings 2462 --work-dir test/tmp/chain-load

Prints one JSON line per stage: pairs, batches, seconds, peak memory of the process and files written. It makes
no model call. ``--chain-every N`` lets every Nth batch answer with one chain, which then passes both challenges,
the publication and its check; ``--stub-cells`` leaves the cells' receipts, budget and event log out as well.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import replace
import json
import os
from pathlib import Path
import resource
import sys
import threading
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from appsec_review.config.host_pins import HOST_PINS_ENV  # noqa: E402
from appsec_review.jobs.job_inference_security_review import chains  # noqa: E402
from appsec_review.review.ledger import merge_shards, project  # noqa: E402
from appsec_review.review.models import SecurityPredicate  # noqa: E402
from tests.host_pins_support import write_host_pins  # noqa: E402
from tests.unit.job_inference_security_review.test_w6_verifier_promotion_and_chains import (  # noqa: E402
    SCHEMAS, _all_checks, _build_env, _turn_final)

FIXED_FINDINGS = 5  # those _build_env makes itself


class StubModel:
    """Counts the pairs it is asked about; the sum of their hashes shows that each one came exactly once."""

    def __init__(self, chain_every: int) -> None:
        self.chain_every, self.entity_of = chain_every, {}
        self.lock = threading.Lock()
        self.calls: Counter[str] = Counter()
        self.pairs = self.checksum = self.chains = 0

    def __call__(self, request: Any, *, timeout_seconds: int) -> Any:
        given = request.task_input["input"]
        if "chain" in given:
            with self.lock:
                self.calls["challenge"] += 1
            return _turn_final({"chain_id": given["chain"]["chain_id"], "gaps": [],
                                "checks": _all_checks(given["chain"]["edges"])})
        return _turn_final(self.compose(given["admitted_pairs"]))

    def compose(self, admitted: list[dict[str, Any]]) -> dict[str, Any]:
        with self.lock:
            self.calls["compose"] += 1
            self.pairs += len(admitted)
            self.checksum += sum(hash((pair["from_claim_id"], pair["to_claim_id"])) for pair in admitted)
            propose = bool(self.chain_every) and self.calls["compose"] % self.chain_every == 0
            self.chains += propose
        if not propose:
            return {"candidates": [], "gaps": []}
        left, right = admitted[0]["from_claim_id"], admitted[0]["to_claim_id"]
        return {"candidates": [{
            "component_claim_ids": [left, right], "objective": f"{left} then {right}", "prerequisites": [],
            "rationale": "Load test",
            "edges": [{"output_entity": self.entity_of[left], "input_entity": self.entity_of[right]}]}], "gaps": []}


def stub_cells(model: StubModel) -> None:
    """After the first cell, answer each one from its record instead of running it."""
    run_cell, first = chains._run_cell, []

    def answer(ctx: Any, cell: Any, *args: Any, **kwargs: Any) -> None:
        if not first:
            run_cell(ctx, cell, *args, **kwargs)
            first.append(cell)
            return
        cell.record = replace(first[0].record, cell_id=cell.cell_id)
        cell.outcome = replace(first[0].outcome, record=cell.record,
                               result=model.compose(cell.spec.task_input["admitted_pairs"]))

    chains._run_cell = answer


def report(stage: str, started: float, attempt: Path, **facts: Any) -> None:
    files = [entry for base, _dirs, names in os.walk(attempt) for entry in (os.path.join(base, n) for n in names)]
    print(json.dumps({
        "stage": stage, "seconds": round(time.monotonic() - started, 1),
        "peak_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024), "files": len(files),
        "bytes": sum(map(os.path.getsize, files)), **facts}), flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--findings", type=int, default=2462)
    parser.add_argument("--open-share", type=float, default=0.265,
                        help="share of findings whose kind can lead to any other; the rest leads to none")
    parser.add_argument("--batch-pairs", type=int, default=chains.DEFAULT_COMPOSE_BATCH_PAIRS)
    parser.add_argument("--slots", type=int, default=8)
    parser.add_argument("--chain-every", type=int, default=0)
    parser.add_argument("--stub-cells", action="store_true")
    parser.add_argument("--work-dir", type=Path, required=True, help="a new folder")
    args = parser.parse_args()
    args.work_dir.mkdir(parents=True)
    os.fsync = lambda _fd: None  # the disk isn't what this measures
    os.environ[HOST_PINS_ENV] = str(write_host_pins(args.work_dir.resolve() / "host-pins.toml"))

    model = StubModel(args.chain_every)
    ctx, _entities, claims, base_shard, projection, adjudications = _build_env(
        args.work_dir.resolve(), infer_fn=model, more_findings=args.findings - FIXED_FINDINGS)
    model.entity_of.update({claim.claim_id: claim.affected_entities[0] for claim in claims})
    ordered = sorted(projection.claims)
    for place, claim_id in enumerate(ordered):
        view = projection.claims[claim_id]
        predicate = (SecurityPredicate.AUTHN_BYPASS if place < args.open_share * len(ordered)
                     else SecurityPredicate.MEMORY_CORRUPTION)
        projection.claims[claim_id] = replace(view, claim=replace(view.claim, security_predicate=predicate))
    ctx.settings = replace(
        ctx.settings, rounds=replace(ctx.settings.rounds, max_attack_chains="all"),
        attack_chains=replace(ctx.settings.attack_chains, max_expansions="all"),
        budgets=replace(ctx.settings.budgets, max_model_turns="all"))
    attempt = ctx.receipts_root.parent
    units, out = attempt / "units", attempt / "out"
    run_cell = chains._run_cell
    if args.stub_cells:
        stub_cells(model)
    started = time.monotonic()
    report("setup", started, attempt, findings=len(ordered))

    def slots(_live: int, _waiting: int) -> int:
        return args.slots

    composed = chains.compose(ctx, projection, adjudications, out_dir=out / "proposals",
                              ledger_path=units / "compose.jsonl", stream="attack_chains.compose_candidates",
                              slots=slots, batch_pairs=args.batch_pairs)
    work = composed["work_accounting"]
    assert work["done"] == work["total"] == model.pairs and work["complete"], work
    pairs = chains.policy.PlausiblePairs(
        ordered, {key: projection.claims[key].claim.security_predicate.value for key in ordered}, (),
        dict.fromkeys(ordered, (0, 0)))
    assert model.checksum == sum(map(hash, pairs)), "a pair is missing or came twice"
    report("compose", started, attempt, pairs=work["total"], batches=model.calls["compose"], chains=model.chains)

    chains._run_cell = run_cell
    previous = None
    for kind in ("refuter", "weakest_link_verifier"):
        started = time.monotonic()
        previous = chains.challenge(ctx, composed, previous, kind=kind, out_dir=out / "chains",
                                    ledger_path=units / f"{kind}.jsonl", stream=f"attack_chains.{kind}", slots=slots)
        report(kind, started, attempt, challenges=len(previous["challenges"]))
    if not args.stub_cells:
        started = time.monotonic()
        merged = merge_shards([base_shard, units / "compose.jsonl", units / "refuter.jsonl",
                               units / "weakest_link_verifier.jsonl"])
        final = project(merged.events)
        report("project", started, attempt, chains=len(final.attack_chains))
        started = time.monotonic()
        chains.verify_publication(ctx.run_root, final, previous["attack_chain_manifest"], SCHEMAS, ctx.run_id)
        report("verify", started, attempt)
    ctx.core.close()


if __name__ == "__main__":
    main()
