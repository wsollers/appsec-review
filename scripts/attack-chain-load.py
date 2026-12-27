#!/usr/bin/env python3
"""Work an attack-chain queue of any length through the real stage, with a stub in place of the model.

    python scripts/attack-chain-load.py --findings 2462 --work-dir test/tmp/chain-load
    python scripts/attack-chain-load.py --findings 620 --chain-every 1 --chains-per-batch 1.75 --hub-share 0.5 \\
        --stub-cells --work-dir test/tmp/chain-load

Prints one JSON line per stage: seconds, peak memory of the process during that stage and files written. It makes no
model call. ``--chain-every N`` lets every Nth batch answer with ``--chains-per-batch`` chains (an average), which
then pass both challenges, the publication, the final units of the inference review and, in a process of their own,
a later job's load of the accepted review (``accepted``: with the recorded chain check; ``gate``: with the full
check). Every finding has a severity and a unit of its own, so that each step of a chain crosses a boundary.
``--hub-share X`` puts one finding in front of that share of the chains. The stage ``finding_packages`` writes the
package of every finding with the chains it is part of. ``--stub-cells`` writes each cell's receipt without running
the cell, so its prompt, budget and event log are left out. Not covered: scores and package manifests, which don't
depend on the chains, and the decision audit, which has a record per chain cell.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import replace
import gc
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from appsec_review.config.host_pins import HOST_PINS_ENV  # noqa: E402
from appsec_review.jobs import accepted_review  # noqa: E402
from appsec_review.jobs.job_inference_security_review import chain_check, chains, stages  # noqa: E402
from appsec_review.review.ledger import merge_shards, project  # noqa: E402
from appsec_review.review.models import SecurityPredicate  # noqa: E402
from appsec_review.runtime.artifacts import seal_tree, unseal_tree  # noqa: E402
from appsec_review.storage import canonical_json, file_sha256  # noqa: E402
from tests.host_pins_support import write_host_pins  # noqa: E402
from tests.unit.job_inference_security_review.test_w6_verifier_promotion_and_chains import (  # noqa: E402
    SCHEMAS, _all_checks, _build_env, _turn_final)

FIXED_FINDINGS = 5  # those _build_env makes itself
REVIEW = "review.json"


class StubModel:
    """Counts the pairs it is asked about; the sum of their hashes shows that each one came exactly once."""

    def __init__(self, chain_every: int, chains_per_batch: float, hub_share: float) -> None:
        self.chain_every, self.chains_per_batch, self.entity_of = chain_every, chains_per_batch, {}
        self.hub, self.hub_share = "", hub_share
        self.lock = threading.Lock()
        self.calls: Counter[str] = Counter()
        self.pairs = self.checksum = self.chains = 0

    def __call__(self, request: Any, *, timeout_seconds: int) -> Any:
        return _turn_final(self.answer(request.task_input["input"]))

    def answer(self, given: Any) -> dict[str, Any]:
        if "chain" in given:
            with self.lock:
                self.calls["challenge"] += 1
            return {"chain_id": given["chain"]["chain_id"], "gaps": [], "checks": _all_checks(given["chain"]["edges"])}
        return self.compose(given["admitted_pairs"])

    def compose(self, admitted: list[dict[str, Any]]) -> dict[str, Any]:
        with self.lock:
            self.calls["compose"] += 1
            self.pairs += len(admitted)
            self.checksum += sum(hash((pair["from_claim_id"], pair["to_claim_id"])) for pair in admitted)
            turn, rest = divmod(self.calls["compose"], self.chain_every) if self.chain_every else (0, 1)
            due = 0 if rest else math.floor(turn * self.chains_per_batch) - math.floor((turn - 1) * self.chains_per_batch)
            chosen = []
            for pair in admitted[:due]:
                steps = [pair["from_claim_id"], pair["to_claim_id"]]
                self.chains += 1
                with_hub = math.floor(self.chains * self.hub_share) > math.floor((self.chains - 1) * self.hub_share)
                chosen.append([self.hub, *steps] if with_hub and self.hub not in steps else steps)
        return {"candidates": [{
            "component_claim_ids": steps, "objective": " then ".join(steps), "prerequisites": [],
            "rationale": "Load test",
            "edges": [{"output_entity": self.entity_of[left], "input_entity": self.entity_of[right]}
                      for left, right in zip(steps, steps[1:])]}
            for steps in chosen], "gaps": []}


def stub_cells(model: StubModel) -> None:
    """After the first cell of each kind, write its receipt with another answer instead of running the cell."""
    run_cell, first, lock = chains._run_cell, {}, threading.Lock()

    def answer(ctx: Any, cell: Any, *args: Any, **kwargs: Any) -> None:
        task = cell.spec.task
        with lock:
            if task not in first:
                run_cell(ctx, cell, *args, **kwargs)
                first[task] = cell, json.loads(cell.outcome.receipt_paths[-1].read_bytes())
                return
        like, receipt = first[task]
        result = model.answer(cell.spec.task_input)
        payload = canonical_json({
            **receipt, "cell_id": cell.cell_id, "attempt_id": f"{cell.cell_id}/attempt-{receipt['attempt']}",
            "result": result, "result_sha256": hashlib.sha256(canonical_json(result)).hexdigest()})
        path = ctx.receipts_root / cell.cell_id / f"attempt-{receipt['attempt']}.json"
        path.parent.mkdir(parents=True)
        path.write_bytes(payload)
        cell.record = replace(like.record, cell_id=cell.cell_id, package_id=cell.spec.package_id,
                              receipt_sha256=hashlib.sha256(payload).hexdigest())
        cell.outcome = replace(like.outcome, record=cell.record, result=result, receipt_paths=(path,))

    chains._run_cell = answer


def memory_mb(name: str) -> int:
    status = Path("/proc/self/status").read_text(encoding="ascii")
    return next(int(line.split()[1]) // 1024 for line in status.splitlines() if line.startswith(f"{name}:"))


class Stage:
    """Times a stage and prints its line; the kernel's memory peak is reset when the stage starts."""

    def __init__(self, name: str, attempt: Path) -> None:
        self.name, self.attempt, self.facts = name, attempt, {}

    def __enter__(self) -> dict[str, Any]:
        gc.collect()
        self.resident = memory_mb("VmRSS")
        Path("/proc/self/clear_refs").write_text("5", encoding="ascii")
        self.started = time.monotonic()
        return self.facts

    def __exit__(self, kind: Any, *_rest: Any) -> None:
        if kind is not None:
            return
        seconds, peak = time.monotonic() - self.started, memory_mb("VmHWM")
        files = [os.path.join(base, name) for base, _dirs, names in os.walk(self.attempt) for name in names]
        print(json.dumps({"stage": self.name, "seconds": round(seconds, 1), "peak_rss_mb": peak,
                          "start_rss_mb": self.resident, "files": len(files),
                          "bytes": sum(map(os.path.getsize, files)), **self.facts}), flush=True)


def final_units(ctx: Any, shards: list[Path], out: Path, chain_cells: dict[str, str], reference: Any,
                adjudications: list[dict[str, Any]]) -> dict[str, Any]:
    """What the units after the chains do with them, in the order of the job; returns the part a later job reads."""
    lanes, folder, attempt = [{"expected_cells": {}, "packages": {}}], out / "claim_ledger", out.parent
    folder.mkdir()
    with Stage("completeness", attempt) as facts:
        started = time.monotonic()
        accounting, projection, merged = stages.audit(lanes, shards, 1.0, additional_cells=chain_cells)
        projection_sha256 = projection.sha256()
        facts["audit_seconds"] = round(time.monotonic() - started, 1)
        _manifest, record = chain_check.perform(ctx.run_root, projection, reference, SCHEMAS, ctx.run_id,
                                                projection_sha256=projection_sha256, out_dir=folder)
        facts.update(events=len(merged.events), chains=record["chains"], checked_files=record["files"]["rows"])
        expected_head = merged.head
    del projection, merged, _manifest
    with Stage("publish_ledger", attempt) as facts:
        merged = stages.merge_verified(shards)
        projection = project(merged.events)
        assert (merged.head, projection.sha256()) == (expected_head, projection_sha256)
        stages.verify_receipts(projection, ctx.receipts_root)
        chain_check.confirm(ctx.run_root, projection, reference, SCHEMAS, ctx.run_id, record,
                            projection_sha256=projection_sha256)
        started = time.monotonic()
        head = stages.write_ledger(merged, projection, folder)
        facts.update(publish_seconds=round(time.monotonic() - started, 1),
                     ledger_mb=round((folder / "claim-ledger.jsonl").stat().st_size / 1e6, 1),
                     projection_mb=round((folder / "projection.json").stat().st_size / 1e6, 1))
        receipt = folder / "ledger-head-receipt.json"
        receipt.write_bytes(canonical_json({**head, "attack_chain_check": record}))
    del projection, merged
    with Stage("handoff_checks", attempt):
        again, projection, merged = stages.audit(lanes, shards, 1.0, additional_cells=chain_cells)
        with (folder / "claim-ledger.jsonl").open("rb") as published:
            assert all(published.readline() == line for line in merged.events.raws()) and not published.read(1)
        assert again.to_json() == accounting.to_json() and projection.sha256() == projection_sha256
        manifest = chain_check.confirm(ctx.run_root, projection, reference, SCHEMAS, ctx.run_id, record,
                                       projection_sha256=projection_sha256)
        gap_ids = [gap.gap_id for gap in projection.gaps]
    packages = out / "findings"
    packages.mkdir()
    reviewed = {"independent": True, "provider_distinct": True, "verifier_model_distinct": True,
                "review_id": "review-" + "a" * 64}
    with Stage("finding_packages", attempt) as facts:
        written = stages.finding_packages(
            projection, adjudications, {"independence": {record["claim_id"]: [reviewed] for record in adjudications}},
            [], manifest_sha256="a" * 64, out_dir=packages, schemas=SCHEMAS, chain_records=manifest["items"])
    sizes = [path.stat().st_size for path in packages.iterdir()]
    chains_of = Counter(claim_id for item in manifest["items"] for claim_id in item["component_claim_ids"])
    crossings = Counter(crossing["crossing_kind"] for item in manifest["items"]
                        for crossing in item["chain_boundary_crossings"])
    print(json.dumps({
        "finding_packages": len(written), "with_composed_severity": sum("composed_severity" in row for row in written),
        "chains_of_largest": max(chains_of.values(), default=0), "crossings": sum(crossings.values()),
        "crossing_kinds": crossings, "largest_package_bytes": max(sizes), "package_bytes": sum(sizes),
        "written_bytes": len(canonical_json(written))}), flush=True)
    return {
        "receipt": {"path": receipt.relative_to(ctx.run_root).as_posix(), "sha256": file_sha256(receipt)},
        "review": {"run_id": ctx.run_id, "ledger_head_sha256": expected_head, "projection_sha256": projection_sha256,
                   "shards": stages.shard_records(ctx.run_root, shards), "gap_ids": gap_ids,
                   "attack_chain_manifest": reference}}


def read_accepted(run_root: Path, attempt: Path, given: dict[str, Any], *, full: bool) -> None:
    """The part of ``load_accepted_review`` whose cost depends on the chains."""
    review = given["review"]
    outputs = {"publication.publish_claim_ledger": {"artifact": given["receipt"]}}
    with Stage("gate" if full else "accepted", attempt) as facts:
        started = time.monotonic()
        _receipt, _ledger, _projection, ledger, record = accepted_review._verify_ledger(run_root, outputs, review)
        facts["ledger_seconds"] = round(time.monotonic() - started, 1)
        manifest = chain_check.confirm(run_root, ledger, review["attack_chain_manifest"], SCHEMAS, review["run_id"],
                                       None if full else record, projection_sha256=review["projection_sha256"])
        accepted_review._active_chains_by_claim(ledger)
        bindings = sorted({(item["artifact"]["path"], item["artifact"]["sha256"]) for item in manifest["items"]})
        facts["chains"] = len([{"path": path, "sha256": digest} for path, digest in bindings])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--findings", type=int, default=2462)
    parser.add_argument("--open-share", type=float, default=0.265,
                        help="share of findings whose kind can lead to any other; the rest leads to none")
    parser.add_argument("--batch-pairs", type=int, default=chains.DEFAULT_COMPOSE_BATCH_PAIRS)
    parser.add_argument("--slots", type=int, default=8)
    parser.add_argument("--chain-every", type=int, default=0)
    parser.add_argument("--chains-per-batch", type=float, default=1.0, help="an average, such as 1.75")
    parser.add_argument("--hub-share", type=float, default=0.0, help="share of the chains that start at one finding")
    parser.add_argument("--stub-cells", action="store_true")
    parser.add_argument("--read", choices=("accepted", "gate"), help="only read a finished --work-dir, as a later job does")
    parser.add_argument("--work-dir", type=Path, required=True, help="a new folder, or a finished one with --read")
    args = parser.parse_args()
    if args.read:
        given = json.loads((args.work_dir / REVIEW).read_bytes())
        read_accepted(Path(given["run_root"]), Path(given["attempt"]), given, full=args.read == "gate")
        return
    args.work_dir.mkdir(parents=True)
    fsync = os.fsync
    os.fsync = lambda _fd: None  # the disk isn't what this measures
    os.environ[HOST_PINS_ENV] = str(write_host_pins(args.work_dir.resolve() / "host-pins.toml"))

    model = StubModel(args.chain_every, args.chains_per_batch, args.hub_share)
    ctx, _entities, claims, base_shard, projection, adjudications = _build_env(
        args.work_dir.resolve(), infer_fn=model, more_findings=args.findings - FIXED_FINDINGS)
    model.entity_of.update({claim.claim_id: claim.affected_entities[0] for claim in claims})
    ordered = sorted(projection.claims)
    model.hub = ordered[0]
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
    if args.stub_cells:
        stub_cells(model)

    def slots(_live: int, _waiting: int) -> int:
        return args.slots

    with Stage("compose", attempt) as facts:
        composed = chains.compose(ctx, projection, adjudications, out_dir=out / "proposals",
                                  ledger_path=units / "compose.jsonl", stream="attack_chains.compose_candidates",
                                  slots=slots, batch_pairs=args.batch_pairs,
                                  component_severities=dict.fromkeys(ordered, "high"),
                                  component_units={claim_id: f"unit-{place}" for place, claim_id in enumerate(ordered)})
        facts.update(findings=len(ordered), pairs=composed["work_accounting"]["total"],
                     batches=model.calls["compose"], chains=model.chains)
    work = composed["work_accounting"]
    assert work["done"] == work["total"] == model.pairs and work["complete"], work
    pairs = chains.policy.PlausiblePairs(
        ordered, {key: projection.claims[key].claim.security_predicate.value for key in ordered}, (),
        dict.fromkeys(ordered, (0, 0)))
    assert model.checksum == sum(map(hash, pairs)), "a pair is missing or came twice"
    assert len(composed["candidates"]) == model.chains, "a chain is missing or came twice"

    publish, published = chains._publish, []

    def timed_publish(*given: Any, **named: Any) -> Any:
        started = time.monotonic()
        try:
            return publish(*given, **named)
        finally:
            published.append(round(time.monotonic() - started, 1))

    chains._publish = timed_publish
    chain_cells, previous = dict(composed["expected_cells"]), None
    for kind in ("refuter", "weakest_link_verifier"):
        with Stage(kind, attempt) as facts:
            previous = chains.challenge(
                ctx, composed, previous, kind=kind, out_dir=out / "chains", ledger_path=units / f"{kind}.jsonl",
                stream=f"attack_chains.{kind}", slots=slots)
            facts["challenges"] = len(previous["challenges"])
            if published:
                facts["publish_seconds"] = published[0]
        chain_cells.update(previous["expected_cells"])
    reference = previous["attack_chain_manifest"]
    shards = [base_shard, *(units / f"{name}.jsonl" for name in ("compose", "refuter", "weakest_link_verifier"))]
    ctx.core.close()
    adjudications = [{**record, "gap_ids": []} for record in adjudications]
    del composed, previous, projection
    with Stage("project", attempt) as facts:
        final = project(merge_shards(shards).events)
        facts["chains"] = len(final.attack_chains)
    with Stage("verify", attempt):
        chains.verify_publication(ctx.run_root, final, reference, SCHEMAS, ctx.run_id)
    del final
    given = final_units(ctx, shards, out, chain_cells, reference, adjudications)
    (args.work_dir / REVIEW).write_bytes(canonical_json(
        {"run_root": str(ctx.run_root), "attempt": str(attempt), **given}))
    os.fsync = fsync
    # As in the job, whose writers have synced every file by the time it seals them.
    subprocess.run(["sync", "--file-system", str(args.work_dir)], check=True)
    with Stage("seal", attempt) as facts:
        facts["sealed_files"] = seal_tree(out / "chains") + seal_tree(out / "claim_ledger")
    unseal_tree(out)
    for read in ("accepted", "gate"):
        subprocess.run([sys.executable, __file__, "--read", read, "--work-dir", str(args.work_dir)], check=True)


if __name__ == "__main__":
    main()
