"""Join conditional CBMC and ESBMC context to its exact accepted scanner seeds, never create new leads."""

from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from appsec_review.indexing.store import open_shard
from appsec_review.review.models import IntegrityError
from appsec_review.review.scope import ScopeGap
from appsec_review.review.units import context_entry

ROLE = "bounded_analysis"
PRODUCERS = {"job_cbmc_analysis": "CBMC", "job_esbmc_analysis": "ESBMC"}
NATIVE_SUFFIXES = (".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh")
JUDGMENTS = frozenset({"counterexample_candidate", "bounded_pass", "inconclusive", "not_attempted"})
_SCHEMAS = {"appsec-review/cbmc-result/1": "CBMC", "appsec-review/esbmc-result/1": "ESBMC"}
_MAX_STUBS = 16


def summary(payload: Mapping[str, Any]) -> dict[str, Any]:
    label = _SCHEMAS.get(str(payload.get("schema")))
    if label is None or payload.get("judgment") not in JUDGMENTS:
        raise IntegrityError("invalid accepted CBMC or ESBMC result")
    return {
        **{key: payload[key] for key in ("judgment", "function", "reason", "property_count", "candidate_count",
                                        "unwind_limits_attempted", "assumptions", "gaps")},
        "counterexamples": [
            {key: prop[key] for key in ("property_id", "description", "source", "trace", "trace_omitted")}
            for prop in payload["properties"] if prop["status"] == "FAILURE" and prop["kind"] == "safety"
            and prop["trace_steps"] > 0 and prop["source"] is not None],
        "omitted_properties": payload["omitted_properties"],
        **(_esbmc_limits(payload) if label == "ESBMC" else {}),
    }


def _esbmc_limits(payload: Mapping[str, Any]) -> dict[str, Any]:
    """What an ESBMC judgment rests on, kept beside it so a pass cannot be read as proof of safety."""
    stubs = payload.get("stubs_reached", [])
    return {
        "engine": "esbmc",
        **{key: payload[key] for key in ("bounds", "input_limits", "branch_coverage", "counterexample_basis")
           if key in payload},
        "stubs_reached": stubs[:_MAX_STUBS],
        "omitted_stubs_reached": payload.get("omitted_stubs_reached", 0) + max(0, len(stubs) - _MAX_STUBS),
        **({"false_safe_conditions": payload["false_safe_conditions"]}
           if payload["judgment"] == "bounded_pass" else {}),
    }


class BoundedAnalysisContext:
    def __init__(self, scope: Any):
        self.by_seed: dict[str, list[Any]] = defaultdict(list)
        self.gaps: dict[str, list[ScopeGap]] = defaultdict(list)
        self.checked: dict[str, set[str]] = defaultdict(set)
        self.shards = scope.select(lambda row: row["name"] == "observations"
                                   and row.get("producer", {}).get("job") in PRODUCERS)
        shard_hashes = {(shard["name"], shard.get("shard_id", "default")): scope.shard_sha256(shard)
                        for shard in self.shards}
        self.labels = [label for job, label in PRODUCERS.items()
                       if any(shard["producer"]["job"] == job for shard in self.shards)]
        rows = list(scope.store.entities(self.shards, kinds=("review_signal",)))
        wanted = sorted({identity for row in rows for identity in row["payload"]["seed_observation_ids"]})
        if not wanted:
            return
        locations = {}
        originals = scope.select(lambda row: row["name"] == "observations"
                                 and row.get("producer", {}).get("job") not in PRODUCERS)
        for shard in originals:
            with open_shard(scope.run_root, shard) as database:
                for start in range(0, len(wanted), 256):
                    ids = wanted[start:start + 256]
                    sql = "SELECT entity_id, path, file_sha256, start_line, end_line FROM locations WHERE entity_id IN (" + ",".join("?" for _ in ids) + ")"
                    for location in database.execute(sql, ids):
                        value = dict(location)
                        previous = locations.setdefault(value["entity_id"], value)
                        if previous != value:
                            raise IntegrityError("Bounded-check originating seed has conflicting source identities")
        for row in rows:
            payload = row["payload"]
            summary(payload)
            label = _SCHEMAS[payload["schema"]]
            # ESBMC names more limits per result; one joined gap keeps packages within their size.
            reasons = payload["gaps"] if label == "CBMC" else ["ESBMC: " + ", ".join(payload["gaps"])]
            for seed in payload["seed_locations"]:
                for identity in seed["observation_ids"]:
                    original = locations.get(identity)
                    if original is None:
                        self.gaps[identity].append(ScopeGap(
                            ROLE, identity, "unavailable",
                            f"{label} seed does not resolve in the accepted scanner inputs"))
                        continue
                    if any(original[key] != seed[key] for key in ("path", "file_sha256", "start_line", "end_line")):
                        raise IntegrityError(f"{label} result names different bytes or lines for its originating seed")
                    self.by_seed[identity].append(context_entry(
                        row["identity"], ROLE, shard_hashes[(row["index"], row["shard_id"])]))
                    self.checked[label].add(identity)
                    for reason in reasons if payload["gaps"] else ():
                        self.gaps[identity].append(ScopeGap(ROLE, identity, "partial", str(reason)))

    def for_leads(self, leads: Sequence[Any]) -> tuple[list[Any], list[ScopeGap]]:
        entries = {}
        gaps = []
        for lead in leads:
            if not lead.path or not lead.path.lower().endswith(NATIVE_SUFFIXES):
                continue
            attached = self.by_seed.get(lead.observation_id, ())
            for item in attached:
                entries[item.id] = item
            gaps.extend(self.gaps.get(lead.observation_id, ()))
            if not self.labels:
                gaps.append(ScopeGap(ROLE, lead.observation_id, "missing",
                                     "No accepted CBMC or ESBMC result for this exact seed; it was not shown safe."))
            gaps.extend(ScopeGap(ROLE, lead.observation_id, "unavailable",
                                 f"No accepted {label} result for this exact seed; it was not shown safe.")
                        for label in self.labels if lead.observation_id not in self.checked[label])
        return [entries[key] for key in sorted(entries)], gaps
